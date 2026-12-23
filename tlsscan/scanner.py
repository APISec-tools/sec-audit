"""Scan orchestration: protocol versions, cipher suites, key-exchange groups,
and the HTTP response headers that reveal the server software."""

from __future__ import annotations

import socket
import ssl
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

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
    version_name,
)
from .hello import build_client_hello
from .probe import Alert, Failure, Reply, ServerHello, probe

CHUNK = 64  # cipher-list size used when a server rejects big hellos

SECTIONS = ("versions", "ciphers", "groups", "http")

# Response headers that name or version the server software (lower case).
# Only these are kept: cookies and other headers never enter the report.
LEAKY_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
_MAX_HEAD = 64 * 1024
_MAX_VALUE = 200      # characters kept of a header value or status line, after escaping
_MAX_HEADERS = 16     # leaky header lines kept from one response


def clean_server_text(s: str, limit: int = _MAX_VALUE) -> str:
    """Make text the server sent safe to print and to hand to other tools.

    The response head is decoded as ISO-8859-1, so every byte becomes one character.
    Non-printable ones (C0 and C1 controls such as ESC and the single-byte CSI 0x9B,
    DEL, no-break space, soft hyphen) become visible \\xNN escapes, so a server cannot
    send terminal escape sequences into the report. A backslash becomes \\\\ so that
    the escapes stay unambiguous. The result is cut to `limit` characters.
    """
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else f"\\u{ord(ch):04x}")
    text = "".join(out)
    return text if len(text) <= limit else text[:limit] + "…"


def parse_response_head(data: bytes) -> HttpInfo:
    """Status line and leaky headers from the bytes of an HTTP response.

    Everything here came from the server, so it is cleaned before any report or
    tool sees it.
    """
    head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1")
    lines = head.split("\r\n")
    if not lines[0].startswith("HTTP/"):
        return HttpInfo(error="no HTTP response to GET / (the port may not serve HTTPS)")
    headers = []
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        if sep and k.strip().lower() in LEAKY_HEADERS and len(headers) < _MAX_HEADERS:
            # The name matched LEAKY_HEADERS, so it is plain ASCII; only the value needs cleaning.
            headers.append((k.strip(), clean_server_text(v.strip())))
    return HttpInfo(status=clean_server_text(lines[0].strip()), headers=headers)


class ScanError(Exception):
    """The target could not be scanned at all (DNS, connection refused...)."""


@dataclass
class HttpInfo:
    """First response to `GET /`: status line and the LEAKY_HEADERS present."""
    status: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)  # (name as sent, value)
    error: str | None = None

    @property
    def code(self) -> int | None:
        parts = self.status.split()
        # isascii(): str.isdigit() also accepts superscripts such as '²', which int() rejects.
        ok = len(parts) > 1 and parts[1].isascii() and parts[1].isdigit()
        return int(parts[1]) if ok else None


@dataclass
class ScanResult:
    host: str
    port: int
    ip: str
    sni: str | None
    sections: set[str]
    started: datetime
    finished: datetime | None = None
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
    http: HttpInfo | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def tls13(self) -> bool:
        return self.protocols.get(TLS13, False)


ProgressFn = Callable[[str], None]


class Scanner:
    def __init__(
        self,
        host: str,
        port: int = 443,
        sni: str | None = None,
        timeout: float = 5.0,
        workers: int = 4,
        progress: ProgressFn | None = None,
    ):
        self.host = host
        self.port = port
        self.sni = sni if sni is not None else host
        self.timeout = timeout
        self.workers = max(1, workers)
        self.progress = progress or (lambda _msg: None)
        self.ip = self._resolve()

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
              key_share_groups=None, want_key_exchange=None) -> Reply:
        hello = build_client_hello(version, ciphers, self.sni, groups, key_share_groups)
        reply = probe(self.ip, self.port, hello, self.timeout, want_key_exchange)
        if isinstance(reply, Failure) and reply.reason.startswith("connect"):
            time.sleep(1.0)  # one retry: a busy server or a rate limiter
            reply = probe(self.ip, self.port, hello, self.timeout, want_key_exchange)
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
        self.progress(f"protocol {version_name(version)}")
        pool = TLS13_CIPHERS if version == TLS13 else LEGACY_CIPHERS
        return self._try(version, pool) is not None

    def enumerate_ciphers(self, version: int) -> tuple[list[Cipher], bool | None, Cipher | None]:
        self.progress(f"ciphers {version_name(version)}")
        remaining = list(TLS13_CIPHERS if version == TLS13 else LEGACY_CIPHERS)
        found: list[Cipher] = []
        while remaining:
            hello = self._try(version, remaining)
            if hello is None:
                break
            chosen = cipher_by_code(hello.cipher)
            found.append(chosen)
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
        weak_first = sorted(reversed(found), key=lambda c: rank[c.strength])
        forward = self._try(version, found)
        backward = self._try(version, weak_first)
        if forward is None or backward is None:
            return None, None
        return forward.cipher == backward.cipher, cipher_by_code(backward.cipher)

    def check_group(self, code: int) -> bool:
        """TLS 1.3: offer only `code`, no key share; a supporting server sends HRR."""
        reply = self._send(TLS13, [c.code for c in TLS13_CIPHERS],
                           groups=[code], key_share_groups=[])
        return (isinstance(reply, ServerHello) and reply.version == TLS13
                and reply.group == code)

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
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")  # reach legacy-only servers too
        except ssl.SSLError:
            pass
        ctx.set_alpn_protocols(["http/1.1"])
        name = self.sni or self.host
        if ":" in name:  # IPv6 literal
            name = f"[{name}]"
        host = name if self.port == 443 else f"{name}:{self.port}"
        request = (f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tlsscan/{__version__}\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii", "replace")
        data = b""
        try:
            with socket.create_connection((self.ip, self.port), timeout=self.timeout) as raw, \
                    ctx.wrap_socket(raw, server_hostname=self.sni or None) as tls:
                tls.sendall(request)
                while b"\r\n\r\n" not in data and len(data) < _MAX_HEAD:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
            if not data:
                return HttpInfo(error=f"HTTPS request failed: {e}")
        return parse_response_head(data)

    # --- orchestration --------------------------------------------------

    def scan(self, sections: Sequence[str] = SECTIONS) -> ScanResult:
        result = ScanResult(self.host, self.port, self.ip, self.sni, set(sections),
                            started=datetime.now(timezone.utc))

        first = self._send(TLS13, [c.code for c in TLS13_CIPHERS])
        if isinstance(first, Failure) and first.reason.startswith("connect"):
            raise ScanError(f"{self.host}:{self.port} ({self.ip}): {first.reason}")

        # Always probed, whatever the sections: every test needs to know that TLS
        # works at all, and a TLS 1.2-only server must not look like "no TLS".
        versions = (TLS13, *reversed(LEGACY_VERSIONS))

        with ThreadPoolExecutor(self.workers) as pool:
            supported = dict(zip(versions, pool.map(self.check_version, versions)))
            result.protocols = supported

            if "ciphers" in sections:
                enabled = [v for v in versions if supported[v]]
                for v, (found, order, pick) in zip(enabled, pool.map(self.enumerate_ciphers, enabled)):
                    result.ciphers[v] = found
                    result.server_order[v] = order
                    if pick is not None:
                        result.weak_first_pick[v] = pick

            if "groups" in sections and supported.get(TLS13):
                self.progress("key exchange groups")
                codes = [g.code for g in GROUPS]
                result.groups = dict(zip(codes, pool.map(self.check_group, codes)))

        if "ciphers" in sections:
            for v in sorted(result.ciphers, reverse=True):
                dhe = [c for c in result.ciphers[v] if c.dhe]
                if v != TLS13 and dhe:
                    result.dh_bits = self.check_dh_size(v, dhe)
                    break

        if "http" in sections and any(supported.values()):
            result.http = self.check_http()

        if not any(supported.values()):
            result.notes.append(
                "No protocol version was accepted. The port may not speak TLS, "
                "or it requires something this scanner does not send (e.g. client certificates or SSLv2)."
            )
        result.finished = datetime.now(timezone.utc)
        return result
