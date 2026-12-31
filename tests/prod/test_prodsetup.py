"""The prod-setup network probes, against local stub servers on 127.0.0.1."""

import base64
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from datetime import UTC, datetime
from pathlib import Path

from prodscan.kb import (
    CredentialsProbe,
    DefaultCert,
    ProdPath,
    ProdKB,
    ProdPort,
    ProdProfile,
)
from prodscan import __version__ as prodscan_version
from prodscan.prodsetup import (
    USER_AGENT,
    CertProbe,
    CredentialsResult,
    PathProbe,
    PortProbe,
    ProdProber,
    default_cert_match,
    frame_ancestors,
    paths_port,
    port_offset,
)
from tlsscan import __version__ as tlsscan_version
from tlsscan.scanner import parse_head
from tlsscan.x509 import CertInfo

SRC = "https://example.test/docs"


def profile(**kw) -> ProdProfile:
    base = dict(guidelines=[SRC], base_port=9443, frame_ancestors_none_breaks=False,
                ports=[], paths=[], default_certs=[], credentials_probe=None)
    base.update(kw)
    return ProdProfile(**base)


def cert_info(subject: dict, self_issued=True, sha256="AB" * 32) -> CertInfo:
    return CertInfo(subject=", ".join(f"{k}={v}" for k, v in subject.items()), issuer="",
                    subject_cn=subject.get("CN", ""), subject_org=subject.get("O", ""),
                    not_before=datetime.now(UTC), not_after=datetime.now(UTC),
                    sha256=":".join(sha256[i:i + 2] for i in range(0, 64, 2)),
                    self_issued=self_issued, subject_attrs=subject)


WSO2_CERT = DefaultCert((("CN", "localhost"), ("O", "WSO2"), ("OU", "WSO2")), (), SRC)


class PureHelperTests(unittest.TestCase):
    def test_port_offset_from_the_nearest_tls_port(self):
        p = profile(ports=[ProdPort(9443, "tls", "mgmt", SRC), ProdPort(8243, "tls", "gw", SRC)])
        self.assertEqual(port_offset(9443, p), 0)
        self.assertEqual(port_offset(9447, p), 4)
        self.assertEqual(port_offset(8247, p), 4)
        self.assertIsNone(port_offset(443, p))      # a load balancer tells nothing
        self.assertIsNone(port_offset(9543, p))     # beyond MAX_OFFSET
        self.assertIsNone(port_offset(9442, p))

    def test_paths_go_to_the_servlet_port_unless_a_front_end_is_scanned(self):
        p = profile(ports=[ProdPort(9443, "tls", "mgmt", SRC), ProdPort(8243, "tls", "gw", SRC),
                           ProdPort(8280, "plain-http", "gw http", SRC)])
        self.assertEqual(paths_port(9447, 4, p), 9447)   # the servlet port itself
        self.assertEqual(paths_port(8247, 4, p), 9447)   # the gateway does not serve them
        self.assertEqual(paths_port(8243, 0, p), 9443)
        self.assertEqual(paths_port(443, 4, p), 443)     # a load balancer fronting them
        self.assertEqual(paths_port(8243, 4, p), 8243)   # not a product port at offset 4

    def test_default_cert_by_subject_needs_self_signed_and_every_attribute(self):
        wso2 = {"C": "US", "ST": "CA", "L": "Santa Clara", "O": "WSO2", "OU": "WSO2",
                "CN": "localhost"}
        self.assertIn("self-signed for CN=localhost, O=WSO2, OU=WSO2",
                      default_cert_match(cert_info(wso2), [WSO2_CERT]))
        self.assertIsNone(default_cert_match(cert_info(wso2, self_issued=False), [WSO2_CERT]))
        self.assertIsNone(default_cert_match(cert_info({**wso2, "OU": "Ops"}), [WSO2_CERT]))
        self.assertIsNone(default_cert_match(cert_info({"CN": "localhost"}), [WSO2_CERT]))

    def test_default_cert_by_fingerprint(self):
        fp = "30311C84503C955D084D9093C171B82DEDE7C6CB98DDD3DA2B0201C2E0BC67F7"
        known = DefaultCert((), (fp,), SRC)
        info = cert_info({"CN": "server"}, self_issued=False, sha256=fp)
        self.assertIn("fingerprint", default_cert_match(info, [WSO2_CERT, known]))
        self.assertIsNone(default_cert_match(cert_info({"CN": "server"}), [known]))

    def test_frame_ancestors(self):
        self.assertEqual(frame_ancestors("frame-src 'self'; frame-ancestors 'self';"), ["'self'"])
        self.assertEqual(frame_ancestors("Frame-Ancestors 'SELF' https://a.test"),
                         ["'self'", "https://a.test"])
        self.assertEqual(frame_ancestors("frame-ancestors 'none'; frame-ancestors *"), ["'none'"])
        self.assertEqual(frame_ancestors("frame-ancestors"), [])
        self.assertIsNone(frame_ancestors("default-src 'self'"))

    def test_credentials_verdict(self):
        for code, accepted in ((200, True), (204, True), (401, False), (403, False),
                               (302, None), (500, None), (None, None)):
            with self.subTest(code):
                self.assertIs(CredentialsResult("/x", "admin", code=code).accepted, accepted)


class ParseHeadTests(unittest.TestCase):
    def test_kept_headers_raw_and_status_cleaned(self):
        data = (b"HTTP/1.1 100 Continue\r\n\r\n"
                b"HTTP/1.1 302 Found\x1b[2J\r\nLocation: /x\r\nSet-Cookie: s=1\r\n"
                b"Content-Security-Policy: frame-ancestors 'self'\r\n\r\nbody")
        head = parse_head(data, ("location", "content-security-policy"))
        self.assertEqual(head.code, 302)
        self.assertEqual(head.status, "HTTP/1.1 302 Found\\x1b[2J")
        self.assertEqual(head.values("location"), ["/x"])
        self.assertEqual(head.values("set-cookie"), [])
        self.assertTrue(head.complete)

    def test_cut_off_and_not_http(self):
        head = parse_head(b"HTTP/1.1 200 OK\r\nLocation: /a\r\nX-Frame-Opt", ("location",))
        self.assertFalse(head.complete)
        self.assertEqual(head.values("location"), ["/a"])
        self.assertIsNone(parse_head(b"\x15\x03\x01\x00\x02\x02\x46", ()))
        self.assertIsNone(parse_head(b"", ()))


class StubHttpServer:
    """Answers each GET from `responses` (path -> raw response bytes; 404 otherwise)
    and records every request head. TLS when `ctx` is given."""

    def __init__(self, responses: dict[str, bytes], ctx: ssl.SSLContext | None = None):
        self.responses = responses
        self.ctx = ctx
        self.requests: list[bytes] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        conn.settimeout(5)
        try:
            stream = self.ctx.wrap_socket(conn, server_side=True) if self.ctx else conn
            with stream:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = stream.recv(4096)
                    if not chunk:
                        return  # a handshake only, or a bare TCP connect
                    data += chunk
                self.requests.append(data)
                path = data.split(b" ")[1].decode()
                stream.sendall(self.responses.get(
                    path, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def paths(self) -> list[str]:
        return [r.split(b" ")[1].decode() for r in self.requests]

    def close(self):
        self.sock.close()


class Listener:
    """A port that accepts TCP connections and counts them, reading nothing."""

    def __init__(self):
        self.accepted = 0
        self.counted = threading.Condition()
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with self.counted:
                self.accepted += 1
                self.counted.notify_all()
            conn.close()

    def wait_for(self, n: int, timeout: float = 5.0) -> int:
        """The count once it reaches n, or after the timeout. A client's connect
        completes in the kernel's queue before this thread's accept() counts it."""
        with self.counted:
            self.counted.wait_for(lambda: self.accepted >= n, timeout)
            return self.accepted

    def close(self):
        self.sock.close()


def closed_port() -> int:
    s = socket.create_server(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def response(status: str, *headers: str) -> bytes:
    lines = [f"HTTP/1.1 {status}", *headers, "Content-Length: 0", "", ""]
    return "\r\n".join(lines).encode("latin-1")


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class ProberLocalTests(unittest.TestCase):
    PORTAL = response("200 OK", "Content-Security-Policy: frame-src 'self'; "
                                "frame-ancestors 'self'", "X-Frame-Options: DENY")
    CONSOLE = response("200 OK", "Content-Security-Policy: frame-ancestors 'none'\x1b[31m")
    CARBON = response("302 Found", "Location: https://localhost/carbon/admin/index.jsp")

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        try:
            cls.wso2_cert = cls.make_cert(
                d, "wso2", "/C=US/ST=CA/L=Mountain View/O=WSO2/OU=WSO2/CN=localhost")
            cls.own_cert = cls.make_cert(d, "own", "/O=Example/CN=localhost")
        except subprocess.CalledProcessError as e:
            cls.tmp.cleanup()
            raise unittest.SkipTest(f"openssl could not make a test certificate: {e.stderr!r}")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @staticmethod
    def make_cert(d: Path, stem: str, subject: str) -> tuple[str, str]:
        cert, key = str(d / f"{stem}.pem"), str(d / f"{stem}-key.pem")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", key], check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-x509", "-key", key, "-out", cert,
                        "-days", "30", "-subj", subject], check=True, capture_output=True)
        return cert, key

    def setUp(self):
        self.closers = []

    def tearDown(self):
        for c in self.closers:
            c.close()

    def tls_server(self, cert, responses) -> StubHttpServer:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*cert)
        server = StubHttpServer(responses, ctx)
        self.closers.append(server)
        return server

    def setup_product(self, cert=None, credentials_code="200 OK", password="admin"):
        """A TLS server (portals, admin paths, credentials probe), a plain-HTTP port
        that answers, one that is closed, an open and a closed internal port."""
        self.https = self.tls_server(cert or self.wso2_cert, {
            "/publisher/": self.PORTAL, "/console": self.CONSOLE, "/carbon/": self.CARBON,
            "/services/": response("500 Internal Server Error"),
            "/api/settings": response(credentials_code),
        })
        self.http = StubHttpServer({"/": response("302 Found", "Location: https://x/")})
        self.internal = Listener()
        self.closers += [self.http, self.internal]
        self.profile = profile(
            ports=[ProdPort(self.https.port, "tls", "HTTPS", SRC),
                   ProdPort(self.http.port, "plain-http", "HTTP", SRC),
                   ProdPort(closed_port(), "plain-http", "Gateway HTTP", SRC, severity="orange"),
                   ProdPort(self.internal.port, "internal", "JMX", SRC),
                   ProdPort(closed_port(), "internal", "Clustering", SRC)],
            paths=[ProdPath("/publisher/", ("admin", "portal"), "Publisher", SRC),
                   ProdPath("/console", ("portal",), "Console", SRC),
                   ProdPath("/carbon/", ("admin",), "Carbon", SRC),
                   ProdPath("/services/", ("admin",), "Services", SRC)],
            default_certs=[WSO2_CERT], base_port=self.https.port,
            credentials_probe=CredentialsProbe("/api/settings", "admin", password, SRC))
        return ProdProber("localhost", "127.0.0.1", self.https.port, timeout=2, workers=2)

    def with_gateway(self) -> ProdProber:
        """setup_product, plus a gateway TLS port that serves none of the paths;
        the prober scans the gateway."""
        self.setup_product()
        self.gateway = self.tls_server(self.own_cert, {})
        self.profile.ports.append(ProdPort(self.gateway.port, "tls", "Gateway HTTPS", SRC))
        return ProdProber("localhost", "127.0.0.1", self.gateway.port, timeout=2, workers=2)

    def authorization_headers(self) -> list[bytes]:
        return [line for r in self.https.requests for line in r.split(b"\r\n")
                if line.lower().startswith(b"authorization:")]

    def test_inside_the_dmz_by_default(self):
        result = self.setup_product().run(self.profile, offset=0)
        self.assertFalse(result.outside)
        # Certificates: the shipped one is recognised by its subject
        [cert] = result.certs
        self.assertIn("self-signed for CN=localhost, O=WSO2, OU=WSO2", cert.default_match)
        # Plain HTTP: one answers, one is closed
        http = {p.name: p for p in result.plain_http}
        self.assertTrue(http["HTTP"].open)
        self.assertEqual(http["HTTP"].http_status, "HTTP/1.1 302 Found")
        self.assertFalse(http["Gateway HTTP"].open)
        self.assertEqual(http["Gateway HTTP"].detail, "refused")
        self.assertEqual(http["Gateway HTTP"].severity, "orange")
        # Portals: framing headers, the server's control characters escaped
        portals = {p.path: p for p in result.portal_paths}
        self.assertEqual(portals["/publisher/"].frame_ancestors, [["'self'"]])
        self.assertEqual(portals["/publisher/"].frame_options, "DENY")
        self.assertEqual(portals["/console"].frame_ancestors, [["'none'\\x1b[31m"]])
        self.assertTrue(all(c.isprintable() for c in portals["/console"].csp[0]))
        # Not from outside: no admin path requested, no internal port touched, no credentials
        self.assertEqual(result.admin_paths, [])
        self.assertEqual(result.internal_ports, [])
        self.assertEqual(self.internal.accepted, 0)
        self.assertEqual(sorted(self.https.paths()), ["/console", "/publisher/"])
        self.assertIsNone(result.credentials)
        self.assertEqual(self.authorization_headers(), [])
        self.assertTrue(any("not probed" in n for n in result.notes))

    def test_outside_the_dmz(self):
        result = self.setup_product().run(self.profile, offset=0, outside=True)
        admin = {p.path: p for p in result.admin_paths}
        self.assertEqual(admin["/carbon/"].code, 302)
        self.assertEqual(admin["/carbon/"].location,
                         "https://localhost/carbon/admin/index.jsp")
        self.assertEqual(admin["/services/"].code, 500)
        # A path with both roles is requested once
        self.assertEqual(self.https.paths().count("/publisher/"), 1)
        self.assertIs(admin["/publisher/"], next(p for p in result.portal_paths
                                                 if p.path == "/publisher/"))
        internal = {p.name: p for p in result.internal_ports}
        self.assertTrue(internal["JMX"].open)
        self.assertFalse(internal["Clustering"].open)
        self.assertEqual(self.internal.wait_for(1), 1)
        self.assertIsNone(result.credentials)

    def test_scanning_the_gateway_requests_paths_on_the_servlet_port(self):
        result = self.with_gateway().run(self.profile, offset=0, outside=True,
                                         try_credentials=True)
        self.assertEqual(result.paths_port, self.https.port)
        self.assertEqual(self.gateway.paths(), [])
        self.assertEqual(sorted(set(self.https.paths())),
                         ["/api/settings", "/carbon/", "/console", "/publisher/", "/services/"])
        self.assertEqual(next(p for p in result.portal_paths if p.path == "/publisher/").code, 200)
        self.assertIs(result.credentials.accepted, True)
        self.assertTrue(any(f"not on the scanned port {self.gateway.port}: that is the "
                            "Gateway HTTPS" in n for n in result.notes))
        # Both certificates are still checked
        self.assertEqual({c.port for c in result.certs}, {self.https.port, self.gateway.port})

    def test_requests_carry_no_parameters_or_body(self):
        self.setup_product().run(self.profile, offset=0, outside=True, try_credentials=True)
        for raw in self.https.requests + self.http.requests:
            line = raw.split(b"\r\n")[0]
            self.assertTrue(line.startswith(b"GET /"), line)
            self.assertNotIn(b"?", line)
            self.assertTrue(raw.endswith(b"\r\n\r\n"))

    def test_every_request_says_prodscan(self):
        """Each probe's request carries prodscan's User-Agent, not tlsscan's, so that
        the server's logs tell the two tools apart."""
        self.setup_product().run(self.profile, offset=0, outside=True, try_credentials=True)
        requests = self.https.requests + self.http.requests
        self.assertGreater(len(requests), 3)
        expected = f"User-Agent: prodscan/{prodscan_version} (tlsscan/{tlsscan_version})"
        self.assertEqual(USER_AGENT, expected.removeprefix("User-Agent: "))
        for raw in requests:
            agents = [line for line in raw.decode().split("\r\n")
                      if line.lower().startswith("user-agent:")]
            self.assertEqual(agents, [expected], raw)

    def test_credentials_probe_is_one_request_and_only_on_opt_in(self):
        for code, accepted in (("200 OK", True), ("401 Unauthorized", False)):
            with self.subTest(code):
                prober = self.setup_product(credentials_code=code, password="s3cret-default")
                result = prober.run(self.profile, offset=0, try_credentials=True)
                auth = self.authorization_headers()
                self.assertEqual(len(auth), 1)
                token = base64.b64encode(b"admin:s3cret-default")
                self.assertEqual(auth[0], b"Authorization: Basic " + token)
                self.assertEqual(self.https.paths().count("/api/settings"), 1)
                self.assertIs(result.credentials.accepted, accepted)
                # The password is never kept in the result
                self.assertNotIn("s3cret-default", repr(result))
                self.tearDown()
                self.setUp()

    def test_own_certificate_and_fingerprint_list(self):
        prober = self.setup_product(cert=self.own_cert)
        result = prober.run(self.profile, offset=0)
        self.assertIsNone(result.certs[0].default_match)
        fp = result.certs[0].info.sha256.replace(":", "")
        self.profile.default_certs.append(DefaultCert((), (fp,), SRC))
        result = prober.run(self.profile, offset=0)
        self.assertIn("fingerprint", result.certs[0].default_match)

    def test_offset_moves_every_profile_port(self):
        prober = self.setup_product()
        shifted = profile(ports=[ProdPort(self.https.port - 3, "tls", "HTTPS", SRC),
                                 ProdPort(self.internal.port - 3, "internal", "JMX", SRC)],
                          default_certs=[WSO2_CERT], base_port=self.https.port - 3)
        result = prober.run(shifted, outside=True)  # offset worked out from the target port
        self.assertEqual((result.offset, result.offset_from), (3, "the scanned port"))
        self.assertEqual(result.certs[0].port, self.https.port)
        self.assertEqual(result.certs[0].default_port, self.https.port - 3)
        self.assertTrue(result.internal_ports[0].open)
        self.assertTrue(any("offset of 3 (from the scanned port)" in n for n in result.notes))
        # An offset from the system's description wins over the scanned port
        result = prober.run(shifted, offset=0, offset_from="deployment.toml")
        self.assertEqual((result.offset, result.offset_from), (0, "deployment.toml"))
        self.assertEqual(result.certs[0].port, self.https.port - 3)
        self.assertTrue(result.offset_known)
        # A scanned port that is no product port (a load balancer's) tells nothing
        far = profile(ports=[ProdPort(self.https.port + 500, "tls", "HTTPS", SRC)],
                      base_port=self.https.port + 500)
        result = prober.run(far)
        self.assertEqual((result.offset, result.offset_known), (0, False))
        self.assertIn("assumed", result.offset_from)
        self.assertEqual(result.scanned_port, self.https.port)

    def test_unreachable_and_non_http_ports(self):
        prober = self.setup_product()
        tls_only = Listener()  # accepts, then closes without a word
        self.closers.append(tls_only)
        p = profile(ports=[ProdPort(closed_port(), "tls", "HTTPS", SRC),
                           ProdPort(tls_only.port, "plain-http", "HTTP", SRC)])
        result = prober.run(p, offset=0)
        self.assertIn("no TLS handshake", result.certs[0].error)
        self.assertTrue(result.plain_http[0].open)
        self.assertIsNone(result.plain_http[0].http_status)
        self.assertTrue(result.plain_http[0].http_error)


if __name__ == "__main__":
    unittest.main()


class InternalPortTimingTests(unittest.TestCase):
    """A firewall that drops connections answers only when the timeout runs out: the
    internal ports are probed all at once unless --workers limits them, the admin
    paths are requested meanwhile, and the progress says what is still silent."""

    def setUp(self):
        self.profile = ProdKB.load().prod_profile("wso2-is")
        self.internal = self.profile.ports_with("internal")
        self.assertGreater(len(self.internal), 4)   # more than the TLS tests' default

    def prober(self, workers=None, port=None, path=None, progress=None):
        prober = ProdProber("h.test", "127.0.0.1", 9443, timeout=5, workers=workers,
                            progress=progress)
        prober.probe_cert = lambda p, offset, certs: CertProbe(p.port + offset, p.port, p.name)
        prober.probe_plain_http = lambda p, offset: PortProbe(p.port + offset, p.port, p.role,
                                                              p.name)
        prober.probe_path = path or (lambda p, port: PathProbe(p.path, p.name, p.roles))

        def probe_port(p, offset):
            (port or (lambda: None))()
            return PortProbe(p.port + offset, p.port, p.role, p.name, open=False,
                             detail="no answer (filtered)")
        prober.probe_port = probe_port
        return prober

    def test_all_at_once_by_default(self):
        together = threading.Barrier(len(self.internal), timeout=3)
        result = self.prober(port=together.wait).run(self.profile, offset=0, outside=True)
        self.assertEqual(len(result.internal_ports), len(self.internal))
        self.assertFalse(together.broken)

    def test_workers_limits_them(self):
        lock, running, most = threading.Lock(), [0], [0]

        def port():
            with lock:
                running[0] += 1
                most[0] = max(most[0], running[0])
            threading.Event().wait(0.05)
            with lock:
                running[0] -= 1
        self.prober(workers=2, port=port).run(self.profile, offset=0, outside=True)
        self.assertEqual(most[0], 2)

    def test_admin_paths_are_requested_while_the_ports_wait(self):
        asked = threading.Event()
        # A path that is also a portal is requested before the ports start: watch the rest
        admin_only = ({p.path for p in self.profile.paths_with("admin")}
                      - {p.path for p in self.profile.paths_with("portal")})
        self.assertTrue(admin_only)

        def path(p, port):
            if p.path in admin_only:
                asked.set()
            return PathProbe(p.path, p.name, p.roles)
        waited = []
        self.prober(port=lambda: waited.append(asked.wait(3)), path=path).run(
            self.profile, offset=0, outside=True)
        self.assertEqual(waited, [True] * len(self.internal))

    def test_the_progress_says_what_is_still_silent(self):
        said = []
        prober = self.prober(port=lambda: threading.Event().wait(0.3),
                             progress=lambda step, detail="": said.append((step, detail)))
        prober.wait_tick = 0.05
        prober.run(self.profile, offset=0, outside=True)
        waiting = [d for s, d in said if s == "production setup: admin paths and internal ports"
                   and d]
        self.assertTrue(waiting)
        self.assertEqual(waiting[0], f"{len(self.internal)} of {len(self.internal)} internal "
                         "ports silent so far, waiting up to 5 s (a firewall may be dropping "
                         "the connections)")


class DryRunContactsTests(unittest.TestCase):
    """contacts() lists what ProdProber.run contacts: kept in step, for every product
    and option."""

    def test_contacts_match_the_probes(self):
        from prodscan.kb import ProdKB
        from prodscan.prodsetup import ProdProber, contacts
        kb = ProdKB.load()
        for pid in ("wso2-apim", "wso2-is"):
            profile = kb.prod_profile(pid)
            for outside in (False, True):
                for creds in (False, True):
                    with self.subTest(pid=pid, outside=outside, creds=creds):
                        sent: list[str] = []
                        prober = ProdProber("h.test", "127.0.0.1", 9447)
                        prober.probe_cert = lambda p, off, _c: sent.append(f"tls {p.port + off}")
                        prober.probe_plain_http = lambda p, off: sent.append(f"http {p.port + off}")
                        prober.probe_port = lambda p, off: sent.append(f"tcp {p.port + off}")
                        prober.probe_path = lambda p, port: sent.append(f"get {port} {p.path}")
                        prober.probe_credentials = lambda c, port: sent.append(f"cred {port} {c.path}")
                        prober.run(profile, offset=4, outside=outside, try_credentials=creds)
                        listed = []
                        for what, items in contacts(profile, 9447, 4, outside=outside,
                                                    try_credentials=creds):
                            kind = ("tls" if what.startswith("TLS") else
                                    "http" if "plain-HTTP" in what else
                                    "tcp" if what.startswith("TCP connect only") else
                                    "cred" if "credentials" in what else "get")
                            for item in items:
                                listed.append(f"{kind} {item.split(' as ')[0].split(' (')[0]}")
                        self.assertEqual(sorted(sent), sorted(listed))
