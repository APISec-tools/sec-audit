"""Scan orchestration: protocol versions, cipher suites, key-exchange groups,
the HTTP response headers that reveal the server software, and the server
certificate."""

from __future__ import annotations

import _ssl
import hashlib
import os
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from . import __version__
from .constants import (
    GROUPS,
    LEGACY_CIPHERS,
    LEGACY_VERSIONS,
    TLS13,
    TLS13_CIPHERS,
    Cipher,
    Strength,
    cipher_by_code,
)
from .hello import COMPRESSION_NULL, COMPRESSION_OFFERED, build_client_hello
from .hsts import HstsPolicy, parse_hsts
from .probe import MAX_CERTIFICATES, Failure, Reply, ServerHello, probe
from .text import clean_server_text
from .x509 import CertInfo, X509Error, parse_certificate

if TYPE_CHECKING:
    from .extension import Extension
    from .recompute import Recomputed

CHUNK = 64  # cipher-list size used when a server rejects big hellos

SECTIONS = ("versions", "ciphers", "groups", "http", "certs")

# OpenSSL verify codes (X509_V_ERR_*) that the trust finding interprets.
V_ERR_CERT_NOT_YET_VALID = 9
V_ERR_CERT_HAS_EXPIRED = 10
V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT = 18


def trust_from_verify_error(code: int, leaf: CertInfo, now: datetime,
                            store_empty: bool) -> bool | None:
    """Whether a failed chain verification still means the chain is trusted.

    OpenSSL checks validity dates only after it has built and trusted the chain,
    and reports an expired leaf and an expired CA certificate with the same code.
    So a date error with the server's own certificate within its dates is about a
    CA certificate: untrusted. With the leaf out of its dates, the chain counts as
    trusted and the cert-expiry finding reports the dates. A self-signed leaf is
    untrusted whatever the CA store holds; other errors from an empty store prove
    nothing (None).
    """
    if code in (V_ERR_CERT_NOT_YET_VALID, V_ERR_CERT_HAS_EXPIRED):
        return not (leaf.not_before <= now <= leaf.not_after)
    if code == V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
        return False
    return None if store_empty else False

# Response headers that name or version the server software (lower case).
# Only these and Strict-Transport-Security are kept: cookies and other headers
# never enter the report.
LEAKY_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
_OWS = " \t"  # optional whitespace around a header value (RFC 9110, 5.6.3)
_MAX_HEAD = 64 * 1024
_HEAD_END = re.compile(rb"\r?\n\r?\n")  # the empty line that ends the response head
# An interim response, which the final one follows (RFC 9110, section 15.2). 101 is
# left out: after it the connection no longer carries HTTP.
_INTERIM = re.compile(rb"HTTP/\d\.\d 1(?!01)\d\d[ \r\n]")
_MAX_HEADERS = 16     # leaky header lines kept from one response


def _final_head(data: bytes | bytearray, start: int = 0,
                scanned: int = 0) -> tuple[int, re.Match | None]:
    """Skip complete interim (1xx) response heads from `start` on. Returns where the
    next head starts, and the match of the empty line that ends it (None if it has not
    ended). The first `scanned` bytes are known to hold no such line."""
    pos = max(start, scanned)
    while (end := _HEAD_END.search(data, pos)) and _INTERIM.match(data, start):
        start = pos = end.end()
    return start, end


def read_response_head(recv: Callable[[int], bytes], data: bytearray) -> None:
    """Append to `data` from `recv` until it holds the head of the final response, the
    peer closes, or the size limit. `data` is the caller's, so that what arrived before
    an exception is kept. Each byte is searched about once, however small the pieces."""
    start = 0
    while len(data) < _MAX_HEAD:
        chunk = recv(4096)
        if not chunk:
            return
        scanned = max(0, len(data) - 3)  # the empty line may straddle two pieces
        data += chunk
        start, end = _final_head(data, start, scanned)
        if end:
            return


def parse_response_head(data: bytes, failure: str | None = None) -> HttpInfo:
    """Status line, leaky headers and HSTS policy from the bytes of an HTTP response.

    A head cut off by a timeout or reset (`failure`, the error, cleaned), an early
    close or the size limit sets `error` and `cut_off`: it could have lost exactly the
    headers that are looked for, so a header missing from it proves nothing. The
    complete lines that did arrive are kept. Interim (1xx) responses are skipped.
    Lines may end with CRLF or a bare LF (RFC 9112, section 2.2).

    Everything here came from the server, so it is cleaned before any report or
    tool sees it. The HSTS value is parsed as sent, and shown cleaned.
    """
    start, end = _final_head(data)
    if not data.startswith(b"HTTP/", start):
        if start == 0:
            return HttpInfo(error="no HTTP response to GET / (the port may not serve HTTPS)")
        if not b"HTTP/".startswith(data[start:]):
            return HttpInfo(error="the server sent an interim (1xx) response to GET /, then "
                                  "something that is not HTTP")
        start, end = len(data), None  # interim responses only, or the next one's first bytes
    error = None
    if end is None:
        if failure:
            why = f"the connection failed after {len(data)} bytes ({failure})"
        elif len(data) >= _MAX_HEAD:
            why = f"they were longer than {_MAX_HEAD // 1024} KB, so tlsscan stopped reading"
        else:
            why = f"the server closed the connection after {len(data)} bytes"
        error = f"the response to GET / was cut off before the end of its headers: {why}"
        # The last line may be incomplete ("max-age=6307" of 63072000): leave it out.
        head = data[start:max(start, data.rfind(b"\n"))].removesuffix(b"\r")
    else:
        head = data[start:end.start()]
    lines = re.split(r"\r?\n", head.decode("iso-8859-1"))
    headers, hsts = [], None
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        name = k.strip().lower()
        if sep and name in LEAKY_HEADERS and len(headers) < _MAX_HEADERS:
            # The name matched LEAKY_HEADERS, so it is plain ASCII; only the value needs cleaning.
            headers.append((k.strip(), clean_server_text(v.strip())))
        elif sep and name == "strict-transport-security" and hsts is None:
            hsts = v.strip(_OWS)  # browsers process only the first one (RFC 6797, 8.1)
    return HttpInfo(status=clean_server_text(lines[0].strip()), headers=headers,
                    hsts=None if hsts is None else clean_server_text(hsts),
                    hsts_policy=None if hsts is None else parse_hsts(hsts),
                    error=error, cut_off=error is not None)


def host_header(name: str, port: int, default_port: int) -> str:
    """The Host header for `name` on `port`: brackets around an IPv6 literal, and
    the port left out when it is the scheme's default."""
    if ":" in name:
        name = f"[{name}]"
    return name if port == default_port else f"{name}:{port}"


# What tlsscan's requests say they are. A tool built on tlsscan passes its own to
# get_head and Scanner, so that a server's logs tell the two apart.
USER_AGENT = f"tlsscan/{__version__}"


def get_head(ip: str, port: int, *, host: str, timeout: float, path: str = "/",
             server_name: str | None = None, tls: bool = True,
             headers: Sequence[tuple[str, str]] = (),
             user_agent: str = USER_AGENT) -> tuple[bytes, str | None]:
    """Send one `GET path` without a body and read the head of the final response.

    Returns the bytes that arrived and, if the exchange failed, the error, cleaned
    (OpenSSL messages quote what the server sent). No bytes and an error: there was
    no response at all. Over TLS (`tls`), with SNI `server_name`, the certificate is
    not verified: callers look at the response, not at trust.
    """
    lines = [f"GET {path} HTTP/1.1", f"Host: {host}", f"User-Agent: {user_agent}",
             "Accept: */*", *(f"{k}: {v}" for k, v in headers), "Connection: close"]
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii", "replace")
    data, failure = bytearray(), None
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            if not tls:
                raw.sendall(request)
                read_response_head(raw.recv, data)
            else:
                ctx = permissive_context()
                ctx.set_alpn_protocols(["http/1.1"])
                with ctx.wrap_socket(raw, server_hostname=server_name or None) as conn:
                    conn.sendall(request)
                    read_response_head(conn.recv, data)
    except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
        failure = clean_server_text(str(e))
    return bytes(data), failure


@dataclass
class ResponseHead:
    """The head of an HTTP response, as parse_head reads it."""
    status: str                     # the status line, cleaned
    code: int | None
    # (lower-case name, value as sent) of the headers asked for, in order. The values
    # are NOT cleaned: parse them, then clean what you keep with clean_server_text.
    headers: list[tuple[str, str]]
    complete: bool                  # False: cut off before the empty line that ends it

    def values(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name]


def parse_head(data: bytes, keep: Sequence[str]) -> ResponseHead | None:
    """Status line and the `keep` headers (lower-case names) of the final response
    in `data`; None if `data` holds no HTTP response. Interim (1xx) responses are
    skipped. Of a head cut off, the last, possibly incomplete line is left out."""
    start, end = _final_head(data)
    if not data.startswith(b"HTTP/", start):
        return None
    if end is None:
        head = data[start:max(start, data.rfind(b"\n"))].removesuffix(b"\r")
    else:
        head = data[start:end.start()]
    lines = re.split(r"\r?\n", head.decode("iso-8859-1"))
    headers = []
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        if sep and k.strip().lower() in keep and len(headers) < _MAX_HEADERS:
            headers.append((k.strip().lower(), v.strip(_OWS)))
    status = clean_server_text(lines[0].strip())
    return ResponseHead(status, HttpInfo(status=status).code, headers, end is not None)


class ScanError(Exception):
    """The target could not be scanned at all (DNS, connection refused...)."""


# SSL_OP_LEGACY_SERVER_CONNECT: Python exposes it from 3.12; the value is OpenSSL's.
OP_LEGACY_SERVER_CONNECT = getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)


def permissive_context() -> ssl.SSLContext:
    """A client context that reaches legacy-only servers and verifies nothing.

    Anonymous and NULL-authentication suites are left out: with them the server
    sends no certificate, and a handshake that "verifies" would have verified
    nothing. OP_LEGACY_SERVER_CONNECT lets OpenSSL 3 connect to old servers
    without secure renegotiation (RFC 5746), which it otherwise refuses.

    TLS 1.0 and 1.1 are allowed on purpose (CodeQL py/insecure-protocol, dismissed as
    "won't fix"): a scanner must reach a legacy-only server to check its headers and
    certificate, and those versions are reported red by the versions check. These
    connections carry no secret: a GET / without credentials, or a handshake.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    ctx.options |= OP_LEGACY_SERVER_CONNECT
    try:
        # Security level 0 also lets the chain check accept weak keys and SHA-1
        # signatures: those are reported by their own findings, not as "untrusted".
        ctx.set_ciphers("ALL:!aNULL:!eNULL:@SECLEVEL=0")
    except ssl.SSLError:
        pass  # an OpenSSL without security levels: keep its default ciphers
    return ctx


# File names OpenSSL looks up in a CA directory: <subject hash>.<n> (c_rehash).
# Others, such as Homebrew's .keepme, hold no CA certificate.
_HASHED_CA_NAME = re.compile(r"[0-9a-f]{8}\.\d+")


def _no_system_cas(ctx: ssl.SSLContext) -> bool:
    """True when the default CA store is empty (python.org macOS builds before
    "Install Certificates.command", minimal containers). A CA directory is read
    lazily, so it counts as present when it holds a file named as OpenSSL looks
    certificates up."""
    if ctx.cert_store_stats().get("x509_ca", 0):
        return False
    capath = ssl.get_default_verify_paths().capath or ""
    for directory in filter(None, capath.split(os.pathsep)):
        try:
            with os.scandir(directory) as entries:
                if any(_HASHED_CA_NAME.fullmatch(e.name) for e in entries):
                    return False
        except OSError:
            continue
    return True


# TLS <= 1.2 suites whose server sends a Certificate message: not anonymous, and
# not authenticated by a pre-shared key, SRP or Kerberos instead.
CERTIFICATE_SUITES = [c for c in LEGACY_CIPHERS if not c.anonymous
                      and not any(k in c.kex for k in ("PSK", "SRP", "KRB5"))]

# Alerts a server sends when it requires a client certificate and gets none
# (RFC 9846 6.2, RFC 5246 7.4.6). Python's SSLError.reason ends with one of these.
_CLIENT_CERT_ALERTS = ("HANDSHAKE_FAILURE", "CERTIFICATE_REQUIRED", "BAD_CERTIFICATE",
                       "CERTIFICATE_UNKNOWN", "UNSUPPORTED_CERTIFICATE", "ACCESS_DENIED")


def _refuses_without_cert(e: Exception) -> bool:
    """Whether a failed handshake ended with an alert that a server requiring a
    client certificate sends. A timeout, a reset or a protocol error is a different
    failure, even from a server that asks for an optional client certificate."""
    reason = getattr(e, "reason", None) or ""
    return isinstance(e, ssl.SSLError) and reason.endswith(
        tuple("ALERT_" + a for a in _CLIENT_CERT_ALERTS))


def verified_chain(tls: ssl.SSLSocket) -> list[bytes] | None:
    """The chain OpenSSL verified, as DER: the server's certificate first, the trust
    anchor last. Unlike what the server sent, it holds no unused certificates. None
    when this Python cannot give it: the public method is new in 3.13, and 3.11 and
    3.12 have only the private one, whose entries are certificate objects."""
    getter = getattr(tls, "get_verified_chain", None) or \
        getattr(getattr(tls, "_sslobj", None), "get_verified_chain", None)
    der_format = getattr(_ssl, "ENCODING_DER", None)
    if getter is None:
        return None
    try:
        chain = getter()
        if not chain:  # the public method returns [] when OpenSSL has no chain
            return None
        return [c if isinstance(c, bytes) else c.public_bytes(der_format) for c in chain]
    except Exception:  # noqa: BLE001 - a private API: whatever it raises, skip the check
        return None


def read_intermediates(chain: list[bytes] | None) -> tuple[list[CertInfo], list[str]]:
    """The intermediate certificates of a verified chain, and notes on what could not
    be checked. The first entry is the server's own certificate and the last the
    trust anchor, whose signature nothing relies on: both are left out here
    (read_trust_anchor reads the anchor, for its key)."""
    if chain is None:
        return [], [("this Python cannot read the verified chain, so the intermediate "
                     "certificates were not checked")]
    infos, notes = [], []
    middle = chain[1:-1]
    if len(middle) > MAX_CERTIFICATES:
        notes.append(f"only the first {MAX_CERTIFICATES} of {len(middle)} intermediate "
                     "certificates were checked")
    for der in middle[:MAX_CERTIFICATES]:
        try:
            infos.append(parse_certificate(der))
        except X509Error as e:
            notes.append(f"an intermediate certificate could not be read ({e}), so it was "
                         "not checked")
    return infos, notes


def read_trust_anchor(chain: list[bytes] | None) -> tuple[CertInfo | None, list[str]]:
    """The last certificate of a verified chain, and notes on what could not be
    checked. Clients rely on its key, not on its signature. A chain of one entry
    has no anchor apart from the server's own certificate, which is judged anyway."""
    if chain is None or len(chain) < 2:
        return None, []
    try:
        return parse_certificate(chain[-1]), []
    except X509Error as e:
        return None, [f"the trust anchor could not be read ({e}), so its key was not checked"]


def _unchecked_chain_note(c: CertCheck) -> str:
    """Why the intermediate certificates of `c` were not checked: OpenSSL hands over
    the chain it verified only when the verifying handshake succeeds."""
    if c.trusted:
        why = ("the server certificate is outside its validity dates, which stopped the "
               "handshake that verifies the chain before the chain could be read")
    elif c.trusted is False:
        why = "the chain did not verify"
    else:
        why = "the chain could not be verified"
    return f"{why}, so the intermediate certificates were not checked"


def _fingerprint(der: bytes | None) -> str:
    if not der:
        return "none"
    return "SHA-256 " + hashlib.sha256(der).hexdigest().upper()[:16] + "…"


@dataclass
class HttpInfo:
    """First response to `GET /`: status line, the LEAKY_HEADERS present, and the
    first Strict-Transport-Security header."""
    status: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)  # (name as sent, value)
    error: str | None = None
    # error: the response head never ended. status, headers and hsts then hold what
    # arrived in complete lines; what is missing from them may have been lost
    cut_off: bool = False
    hsts: str | None = None                 # the header's value, cleaned; None if absent
    hsts_policy: HstsPolicy | None = None   # what browsers make of it

    @property
    def code(self) -> int | None:
        parts = self.status.split()
        # isascii(): str.isdigit() also accepts superscripts such as '²', which int() rejects.
        ok = len(parts) > 1 and parts[1].isascii() and parts[1].isdigit()
        return int(parts[1]) if ok else None


@dataclass
class CertCheck:
    """The certificate the server sent, and whether its chain verifies."""
    info: CertInfo | None = None
    error: str | None = None            # certificate not retrieved or not readable
    trusted: bool | None = None         # None: trust not determined (see trust_error)
    verify_code: int | None = None      # OpenSSL X509_V_ERR_* code when verification failed
    verify_message: str = ""
    trust_store: str = "system CA store"
    trust_error: str | None = None
    # trust_error comes from the CA store (empty, or unreadable), not from the server
    store_problem: bool = False
    client_cert_required: bool = False  # the handshake failed after a CertificateRequest
    # The CA certificates between the server's and the trust anchor, from the chain
    # OpenSSL verified; filled only when it verified the certificate checked here
    intermediates: list[CertInfo] = field(default_factory=list)
    chain_notes: list[str] = field(default_factory=list)  # what of the chain was not checked
    # The last certificate of that chain: clients rely on its key (not its signature)
    trust_anchor: CertInfo | None = None
    # Every intermediate, and the trust anchor's key, was read and checked
    # (vacuously when OpenSSL found the server certificate to be self-signed). False:
    # cert-key and cert-signature judged the server's own certificate only.
    intermediates_checked: bool = False


# Where a setting of the run came from, as the reports say it
FROM_COMMAND_LINE, FROM_DEFAULT = "command line", "default"


@dataclass
class RunOption:
    """One setting of the run, as the reports show it: its name (the inventory's key,
    the option without its dashes), its value in words, and where it came from
    (FROM_COMMAND_LINE, FROM_DEFAULT, or what a tool built on tlsscan says, such as the
    inventory)."""
    name: str
    value: str
    source: str

    def to_dict(self) -> dict:
        return {"name": self.name, "value": self.value, "source": self.source}


@dataclass
class ScanResult:
    host: str
    port: int
    ip: str
    sni: str | None
    sections: set[str]
    started: datetime
    finished: datetime | None = None
    scheme: str = "https"  # the protocol on the port, as given in the target
    # version -> supported? (only versions that were tested appear)
    protocols: dict[int, bool] = field(default_factory=dict)
    # version -> accepted ciphers, in server preference order when it has one
    ciphers: dict[int, list[Cipher]] = field(default_factory=dict)
    # version -> True (server picks), False (client picks), None (one cipher only)
    server_order: dict[int, bool | None] = field(default_factory=dict)
    # version -> suite chosen when the client lists its weakest suites first
    weak_first_pick: dict[int, Cipher] = field(default_factory=dict)
    # group code -> supported? (TLS 1.3 only; empty if TLS 1.3 is off)
    groups: dict[int, bool] = field(default_factory=dict)
    dh_bits: int | None = None
    # From one hello at the highest TLS <= 1.2 version ("versions" section); None
    # when not checked, not answered, or the server speaks TLS 1.3 only
    secure_renegotiation: bool | None = None  # renegotiation_info in the ServerHello
    compression: int | None = None            # compression method chosen, 0 = none
    http: HttpInfo | None = None
    cert: CertCheck | None = None
    # What tools built on tlsscan attach, by name (see extension.py); tlsscan itself
    # attaches nothing
    extensions: dict[str, Extension] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    # The settings of the run (RunOption), in the order the reports list them; set by
    # the command that ran the scan
    options: list[RunOption] = field(default_factory=list)
    # Set when the result was rebuilt from an earlier --json report (--from): no test
    # ran, and evaluate() and unknowns() return what that report measured
    recomputed: Recomputed | None = None

    @property
    def tls13(self) -> bool:
        return self.protocols.get(TLS13, False)


# progress(step, detail=""): the scan is at `step` ("cipher suites"); `detail` says how
# far into it ("6 accepted so far"). Steps come one after the other; details of a step
# may come from several threads, each call with the whole detail.
ProgressFn = Callable[..., None]


class Scanner:
    def __init__(
        self,
        host: str,
        port: int = 443,
        sni: str | None = None,
        timeout: float = 5.0,
        workers: int = 4,
        progress: ProgressFn | None = None,
        cafile: str | None = None,
        scheme: str = "https",
        user_agent: str = USER_AGENT,
    ):
        self.host = host
        self.user_agent = user_agent    # for the http section's GET /
        self.scheme = scheme
        self.port = port
        self.sni = sni if sni is not None else host
        self.cafile = cafile
        self.timeout = timeout
        self.workers = max(1, workers)
        self.progress = progress or (lambda _step, _detail="": None)
        self._lock = threading.Lock()
        self._step: str | None = None    # the step whose checks _tick counts
        self._total: int | None = None
        self._count = 0
        self.ip = self._resolve()

    def _begin(self, step: str | None, total: int | None = None) -> None:
        """Start a step whose checks run in parallel and call _tick as they finish:
        "n of total", or "n accepted so far" without a total. None: no counted step."""
        with self._lock:
            self._step, self._total, self._count = step, total, 0
        if step is not None:
            self.progress(step, f"0 of {total}" if total else "")

    def _tick(self) -> None:
        with self._lock:
            if self._step is None:
                return
            self._count += 1
            step, total, n = self._step, self._total, self._count
        self.progress(step, f"{n} of {total}" if total else f"{n} accepted so far")

    def _resolve(self) -> str:
        try:
            infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ScanError(f"cannot resolve {self.host}: {e.strerror}") from e
        # Prefer IPv4 when the name has both kinds of address.
        infos.sort(key=lambda i: i[0] != socket.AF_INET)
        return infos[0][4][0]

    # --- low level ------------------------------------------------------

    def _send(self, version: int, ciphers: Sequence[int], *, groups=None,
              key_share_groups=None, want_key_exchange=None, want_certificate=False,
              compression=(COMPRESSION_NULL,)) -> Reply:
        hello = build_client_hello(version, ciphers, self.sni, groups, key_share_groups,
                                   compression)
        reply = probe(self.ip, self.port, hello, self.timeout, want_key_exchange,
                      want_certificate)
        if isinstance(reply, Failure) and reply.reason.startswith("connect"):
            time.sleep(1.0)  # one retry: a busy server or a rate limiter
            reply = probe(self.ip, self.port, hello, self.timeout, want_key_exchange,
                      want_certificate)
        return reply

    def _accepts(self, version: int, offered: Sequence[int], reply: Reply) -> ServerHello | None:
        if not isinstance(reply, ServerHello):
            return None
        if reply.version != version or reply.cipher not in offered:
            return None
        return reply

    def _try(self, version: int, ciphers: Sequence[Cipher], **kw) -> ServerHello | None:
        """Offer `ciphers`; on refusal of a big list, retry it in chunks."""
        codes = [c.code for c in ciphers]
        hello = self._accepts(version, codes, self._send(version, codes, **kw))
        if hello or len(codes) <= CHUNK:
            return hello
        for i in range(0, len(codes), CHUNK):
            chunk = codes[i:i + CHUNK]
            hello = self._accepts(version, chunk, self._send(version, chunk, **kw))
            if hello:
                return hello
        return None

    # --- checks ---------------------------------------------------------

    def check_version(self, version: int) -> bool:
        pool = TLS13_CIPHERS if version == TLS13 else LEGACY_CIPHERS
        try:
            return self._try(version, pool) is not None
        finally:
            self._tick()

    def enumerate_ciphers(self, version: int) -> tuple[list[Cipher], bool | None, Cipher | None]:
        remaining = list(TLS13_CIPHERS if version == TLS13 else LEGACY_CIPHERS)
        found: list[Cipher] = []
        while remaining:
            hello = self._try(version, remaining)
            if hello is None:
                break
            chosen = cipher_by_code(hello.cipher)
            found.append(chosen)
            self._tick()
            remaining = [c for c in remaining if c.code != hello.cipher]
        return found, *self.server_preference(version, found)

    def server_preference(self, version: int, found: list[Cipher]) -> tuple[bool | None, Cipher | None]:
        """Offer the accepted suites twice: in the order found, then weakest first.

        Returns (enforced, weak_first_pick). enforced is True when the server picks
        the same suite both times (it imposes its own order), None when there is
        nothing to choose. weak_first_pick is what a client listing its weakest
        suites first would get.
        """
        if len(found) < 2:
            return None, None
        rank = {Strength.INSECURE: 0, Strength.WEAK: 1, Strength.STRONG: 2}
        # Weakest first; within a strength, the opposite of the server's order, so a
        # server that just takes the client's first pick shows it.
        weak_first = [c for _, c in sorted(enumerate(found),
                                           key=lambda ic: (rank[ic[1].strength], -ic[0]))]
        forward = self._try(version, found)
        backward = self._try(version, weak_first)
        if forward is None or backward is None:
            return None, None
        return forward.cipher == backward.cipher, cipher_by_code(backward.cipher)

    def check_group(self, code: int) -> bool:
        """TLS 1.3: offer only `code`, no key share; a supporting server sends HRR."""
        reply = self._send(TLS13, [c.code for c in TLS13_CIPHERS],
                           groups=[code], key_share_groups=[])
        self._tick()
        return (isinstance(reply, ServerHello) and reply.version == TLS13
                and reply.group == code)

    def check_renegotiation_and_compression(self, version: int) -> tuple[bool | None, int | None]:
        """One TLS <= 1.2 hello offering DEFLATE, LZS and null compression, and the
        renegotiation SCSV (as every legacy hello does). Returns (secure_renegotiation,
        compression method the server chose); None where no answer was had. The
        method is returned as chosen, even one that was not offered (findings
        reports that as unknown).

        A server that does not accept a hello with compression methods (it refuses, or
        the connection drops) is asked again with null only: its renegotiation answer still counts, compression stays unknown.
        tlsscan never renegotiates: it only reads what the ServerHello signals.
        """
        self.progress("renegotiation and compression")
        hello = self._try(version, LEGACY_CIPHERS, compression=COMPRESSION_OFFERED)
        if hello is not None:
            return hello.secure_renegotiation, hello.compression
        hello = self._try(version, LEGACY_CIPHERS)
        if hello is not None:
            return hello.secure_renegotiation, None
        return None, None

    def check_dh_size(self, version: int, dhe: list[Cipher]) -> int | None:
        self.progress("DH parameters")
        codes = [c.code for c in dhe]
        reply = self._send(version, codes, want_key_exchange="dhe")
        hello = self._accepts(version, codes, reply)
        return hello.dh_bits if hello else None

    def check_http(self) -> HttpInfo:
        """Complete a real handshake and send `GET /`; read only the response head.

        Certificates are not verified: this looks at headers, not at trust.
        """
        self.progress("HTTP headers")
        data, failure = get_head(self.ip, self.port, server_name=self.sni,
                                 host=host_header(self.sni or self.host, self.port, 443),
                                 timeout=self.timeout, user_agent=self.user_agent)
        if failure and not data:
            return HttpInfo(error=f"HTTPS request failed: {failure}")
        return parse_response_head(data, failure)

    def _handshake(self, ctx: ssl.SSLContext,
                   on_open: Callable[[ssl.SSLSocket], None] | None = None) -> bytes | None:
        """Complete a handshake with `ctx`; return the server's certificate (DER).
        `on_open`, if given, is called with the TLS socket before it closes.

        One retry after a reset or timeout: after the protocol probes, a busy server or
        a rate limiter may drop the connection.
        """
        for attempt in (1, 2):
            try:
                with socket.create_connection((self.ip, self.port), timeout=self.timeout) as raw, \
                        ctx.wrap_socket(raw, server_hostname=self.sni or None) as tls:
                    if on_open is not None:
                        on_open(tls)
                    return tls.getpeercert(binary_form=True)
            except (ConnectionError, TimeoutError):
                if attempt == 2:
                    raise
                time.sleep(1.0)
        return None  # not reached

    def _raw_certificate(self, version: int) -> ServerHello | None:
        """The TLS <= 1.2 handshake read without completing it: certificates and
        CertificateRequest, which are not encrypted before TLS 1.3.

        Only suites that authenticate with a certificate are offered, in chunks
        if the server refuses the whole list, as for the protocol probes."""
        return self._try(version, CERTIFICATE_SUITES, want_certificate=True)

    def check_certificate(self, legacy_version: int | None = None) -> CertCheck:
        """Read the server certificate, then check that its chain verifies.

        The first handshake verifies nothing and only fetches the certificate. The
        second uses the same protocol and cipher settings, so that a legacy-only
        server is not mistaken for an untrusted one, and verifies the chain against
        the system CA store or --cafile. Host names are not checked there: the
        cert-hostname finding does that against the name tlsscan was given.

        If that first handshake fails and the server speaks `legacy_version` (TLS 1.2
        or older), the certificate is read from the raw handshake messages instead.
        When the server asked for a client certificate there and refused the
        handshake with a certificate alert, it requires one: no handshake can
        complete, and trust stays undetermined.

        The certificate the second handshake verified must be the one the first
        returned. Otherwise (a load balancer with different certificates, a
        certificate replaced between the two), trust stays undetermined too.
        """
        self.progress("certificate")
        out = CertCheck(trust_store=self.cafile or "system CA store")
        failure = None
        try:
            der = self._handshake(permissive_context())
        except (OSError, ValueError) as e:
            der, failure = None, f"the TLS handshake failed: {clean_server_text(str(e))}"
            hello = self._raw_certificate(legacy_version) if legacy_version else None
            if hello is not None:
                out.client_cert_required = hello.cert_request and _refuses_without_cert(e)
                der = hello.certificates[0] if hello.certificates else None
        if not der:
            out.error = failure or "the server sent no certificate"
            if out.client_cert_required:
                out.error += ". The server asks for a client certificate, which tlsscan does not have"
            return out
        try:
            out.info = parse_certificate(der)
        except X509Error as e:
            out.error = f"the certificate could not be read: {e}"
            return out
        if out.client_cert_required:
            out.trust_error = (f"the server asks for a client certificate and {failure}, so no "
                               "handshake could complete to verify the chain")
        else:
            self._verify_chain(out, der)
        if out.info.self_issued and out.verify_code == V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
            # No CA certificate vouches for it. The names alone do not show that: a CA
            # can have the same name as the certificate it signed.
            out.intermediates_checked = True
        elif not out.intermediates_checked and not out.chain_notes:
            out.chain_notes.append(_unchecked_chain_note(out))
        return out

    def _verify_chain(self, out: CertCheck, der: bytes) -> None:
        """Second handshake of check_certificate: verify the chain of `der` and, if it
        verifies, read its intermediate certificates."""
        ctx = permissive_context()
        ctx.verify_mode = ssl.CERT_REQUIRED
        try:
            if self.cafile:
                ctx.load_verify_locations(cafile=self.cafile)
                # Also accept an internal intermediate CA as the trust anchor.
                ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            else:
                ctx.load_default_certs()
        except (OSError, ssl.SSLError) as e:
            out.trust_error = f"cannot load {out.trust_store}: {e}"
            out.store_problem = True
            return
        seen: dict[str, list[bytes] | None] = {}
        try:
            verified = self._handshake(ctx, lambda tls: seen.update(chain=verified_chain(tls)))
            if verified == der:
                out.trusted = True
                out.intermediates, out.chain_notes = read_intermediates(seen.get("chain"))
                if seen.get("chain") is not None:
                    out.trust_anchor, notes = read_trust_anchor(seen["chain"])
                    out.chain_notes += notes
                out.intermediates_checked = not out.chain_notes
            else:
                out.trust_error = (
                    "the verifying handshake got a different certificate "
                    f"({_fingerprint(verified)}) from the one checked here, so its chain "
                    "says nothing about this one. A load balancer may serve several "
                    "certificates, or the certificate was replaced during the scan")
        except ssl.SSLCertVerificationError as e:
            out.verify_code = e.verify_code
            out.verify_message = clean_server_text(str(e.verify_message or e))
            store_empty = not self.cafile and _no_system_cas(ctx)
            out.trusted = trust_from_verify_error(e.verify_code, out.info,
                                                  datetime.now(UTC), store_empty)
            if out.trusted is None:
                out.store_problem = True
                out.trust_error = (
                    "Python found no CA certificates to verify the chain with, so "
                    f"\"{out.verify_message}\" may only mean that the CA store is empty")
        except (OSError, ValueError) as e:
            out.trust_error = f"the verifying handshake failed: {clean_server_text(str(e))}"

    # --- orchestration --------------------------------------------------

    def scan(self, sections: Sequence[str] = SECTIONS) -> ScanResult:
        result = ScanResult(self.host, self.port, self.ip, self.sni, set(sections),
                            started=datetime.now(UTC), scheme=self.scheme)

        first = self._send(TLS13, [c.code for c in TLS13_CIPHERS])
        if isinstance(first, Failure) and first.reason.startswith("connect"):
            raise ScanError(f"{self.host}:{self.port} ({self.ip}): {first.reason}")

        # Always probed, whatever the sections: every test needs to know that TLS
        # works at all, and a TLS 1.2-only server must not look like "no TLS".
        versions = (TLS13, *reversed(LEGACY_VERSIONS))

        with ThreadPoolExecutor(self.workers) as pool:
            self._begin("protocol versions", len(versions))
            supported = dict(zip(versions, pool.map(self.check_version, versions)))
            result.protocols = supported

            if "ciphers" in sections:
                enabled = [v for v in versions if supported[v]]
                self._begin("cipher suites")
                for v, (found, order, pick) in zip(enabled, pool.map(self.enumerate_ciphers, enabled)):
                    result.ciphers[v] = found
                    result.server_order[v] = order
                    if pick is not None:
                        result.weak_first_pick[v] = pick

            if "groups" in sections and supported.get(TLS13):
                codes = [g.code for g in GROUPS]
                self._begin("key exchange groups", len(codes))
                result.groups = dict(zip(codes, pool.map(self.check_group, codes)))
            self._begin(None)

        if "ciphers" in sections:
            for v in sorted(result.ciphers, reverse=True):
                dhe = [c for c in result.ciphers[v] if c.dhe]
                if v != TLS13 and dhe:
                    result.dh_bits = self.check_dh_size(v, dhe)
                    break

        legacy = next((v for v in reversed(LEGACY_VERSIONS) if supported.get(v)), None)
        if "versions" in sections and legacy is not None:
            result.secure_renegotiation, result.compression = \
                self.check_renegotiation_and_compression(legacy)

        if "http" in sections and any(supported.values()):
            result.http = self.check_http()

        if "certs" in sections and any(supported.values()):
            result.cert = self.check_certificate(legacy)

        if not any(supported.values()):
            result.notes.append(
                "No protocol version was accepted. The port may not speak TLS, "
                "or it requires something this scanner does not send (e.g. client certificates or SSLv2)."
            )
        result.finished = datetime.now(UTC)
        return result
