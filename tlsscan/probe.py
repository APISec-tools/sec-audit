"""Send one ClientHello and classify the server's first reply."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

from .constants import ALERT_DESCRIPTIONS

CONTENT_ALERT = 21
CONTENT_HANDSHAKE = 22

ALERT_WARNING = 1
ALERT_CLOSE_NOTIFY = 0

HS_SERVER_HELLO = 2
HS_CERTIFICATE = 11
HS_SERVER_KEY_EXCHANGE = 12
HS_CERTIFICATE_REQUEST = 13
HS_SERVER_HELLO_DONE = 14

MAX_CERTIFICATES = 16  # certificates kept from a TLS <= 1.2 Certificate message

EXT_SUPPORTED_VERSIONS = 43
EXT_KEY_SHARE = 51
EXT_RENEGOTIATION_INFO = 0xFF01  # RFC 5746

# A HelloRetryRequest is a ServerHello with this fixed "random" (RFC 9846 4.2.3).
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

MAX_READ = 256 * 1024  # certificate chains can be big; stop well before this


@dataclass(slots=True)
class ServerHello:
    version: int          # negotiated version (from supported_versions when present)
    cipher: int
    group: int | None = None  # TLS 1.3 key_share group
    hrr: bool = False         # True for a HelloRetryRequest
    dh_bits: int | None = None  # TLS <= 1.2 DHE: prime size from ServerKeyExchange
    ecdhe_group: int | None = None  # TLS <= 1.2 ECDHE: named curve from ServerKeyExchange
    certificates: list[bytes] = field(default_factory=list)  # TLS <= 1.2: DER, server's first
    cert_request: bool = False  # TLS <= 1.2: the server sent a CertificateRequest
    compression: int = 0        # compression method the server chose (0 = null)
    # The server sent renegotiation_info: it supports secure renegotiation (RFC 5746)
    secure_renegotiation: bool = False


@dataclass(slots=True)
class Alert:
    level: int
    description: int

    @property
    def name(self) -> str:
        return ALERT_DESCRIPTIONS.get(self.description, f"alert_{self.description}")


@dataclass(slots=True)
class Failure:
    reason: str  # "timeout", "reset", "closed", "malformed: ...", "connect: ..."


Reply = ServerHello | Alert | Failure


class ParseError(Exception):
    pass


@dataclass(slots=True)
class _Reader:
    data: bytes
    pos: int = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ParseError("truncated")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("!H", self.take(2))[0]

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def remaining(self) -> int:
        return len(self.data) - self.pos


def parse_server_hello(body: bytes) -> ServerHello:
    """Parse a ServerHello handshake body (without the 4-byte handshake header)."""
    r = _Reader(body)
    legacy_version = r.u16()
    random = r.take(32)
    r.take(r.u8())  # session id
    cipher = r.u16()
    compression = r.u8()
    hello = ServerHello(version=legacy_version, cipher=cipher, hrr=random == HRR_RANDOM,
                        compression=compression)
    if r.remaining() >= 2:
        ext_r = _Reader(r.take(r.u16()))
        while ext_r.remaining() >= 4:
            ext_type = ext_r.u16()
            ext_body = ext_r.take(ext_r.u16())
            if ext_type == EXT_RENEGOTIATION_INFO:
                hello.secure_renegotiation = True
            elif ext_type == EXT_SUPPORTED_VERSIONS and len(ext_body) >= 2:
                hello.version = struct.unpack("!H", ext_body[:2])[0]
            elif ext_type == EXT_KEY_SHARE and len(ext_body) >= 2:
                # ServerHello: group + key; HRR: selected_group only
                hello.group = struct.unpack("!H", ext_body[:2])[0]
    return hello


def parse_certificate_list(body: bytes) -> list[bytes]:
    """DER certificates from a TLS <= 1.2 Certificate message (RFC 5246 7.4.2)."""
    r = _Reader(body)
    entries = _Reader(r.take(r.u24()))
    out = []
    while entries.remaining() and len(out) < MAX_CERTIFICATES:
        out.append(entries.take(entries.u24()))
    return out


def parse_server_key_exchange(body: bytes, hello: ServerHello, dhe: bool) -> None:
    """Fill in DH prime size or ECDHE curve from a TLS <= 1.2 ServerKeyExchange."""
    r = _Reader(body)
    if dhe:
        p = r.take(r.u16()).lstrip(b"\x00")
        hello.dh_bits = len(p) * 8 - (8 - p[0].bit_length()) if p else 0
    else:
        if r.u8() == 3:  # named_curve
            hello.ecdhe_group = r.u16()


class _Stream:
    """Reassemble TLS records into handshake messages and alerts."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""
        self.hs_buf = b""
        self.total = 0

    def _recv(self) -> bool:
        chunk = self.sock.recv(16384)
        if not chunk:
            return False
        self.total += len(chunk)
        if self.total > MAX_READ:
            raise ParseError("server reply too large")
        self.buf += chunk
        return True

    def next_item(self) -> tuple[int, bytes] | Alert | None:
        """Return (handshake_type, body), an Alert, or None if the peer closed."""
        while True:
            # Complete handshake message already buffered?
            if len(self.hs_buf) >= 4:
                hs_len = int.from_bytes(self.hs_buf[1:4], "big")
                if len(self.hs_buf) >= 4 + hs_len:
                    hs_type = self.hs_buf[0]
                    body = self.hs_buf[4:4 + hs_len]
                    self.hs_buf = self.hs_buf[4 + hs_len:]
                    return hs_type, body
            # Complete record buffered?
            if len(self.buf) >= 5:
                ctype = self.buf[0]
                rec_len = struct.unpack("!H", self.buf[3:5])[0]
                if ctype not in (CONTENT_ALERT, CONTENT_HANDSHAKE, 20, 23):
                    raise ParseError(f"not TLS (record type {ctype})")
                if len(self.buf) >= 5 + rec_len:
                    payload = self.buf[5:5 + rec_len]
                    self.buf = self.buf[5 + rec_len:]
                    if ctype == CONTENT_ALERT and len(payload) >= 2:
                        return Alert(payload[0], payload[1])
                    if ctype == CONTENT_HANDSHAKE:
                        self.hs_buf += payload
                    continue
            if not self._recv():
                return None


def probe(
    ip: str,
    port: int,
    hello: bytes,
    timeout: float,
    want_key_exchange: str | None = None,
    want_certificate: bool = False,
) -> Reply:
    """Send `hello` and return the server's answer.

    want_key_exchange: "dhe" or "ecdhe" to keep reading a TLS <= 1.2
    handshake up to the ServerKeyExchange and record its parameters.
    want_certificate: keep reading a TLS <= 1.2 handshake up to the
    ServerHelloDone and record the certificates and any CertificateRequest.
    Those messages are not encrypted before TLS 1.3.
    """
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError as e:
        return Failure(f"connect: {e.strerror or e}")
    server_hello: ServerHello | None = None
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        stream = _Stream(sock)
        while True:
            item = stream.next_item()
            if item is None:
                return server_hello or Failure("closed")
            if isinstance(item, Alert):
                if item.level == ALERT_WARNING and item.description != ALERT_CLOSE_NOTIFY:
                    # e.g. unrecognized_name before the ServerHello (older Apache and
                    # Java servers whose names do not match the SNI): not a refusal.
                    continue
                return server_hello or item
            hs_type, body = item
            if hs_type == HS_SERVER_HELLO and server_hello is None:
                server_hello = parse_server_hello(body)
                more = want_key_exchange or want_certificate
                if not more or server_hello.hrr or server_hello.version >= 0x0304:
                    return server_hello
            elif server_hello is None:
                continue
            elif hs_type == HS_CERTIFICATE and want_certificate:
                server_hello.certificates = parse_certificate_list(body)
            elif hs_type == HS_SERVER_KEY_EXCHANGE and want_key_exchange:
                parse_server_key_exchange(body, server_hello, want_key_exchange == "dhe")
                if not want_certificate:
                    return server_hello
            elif hs_type == HS_CERTIFICATE_REQUEST:
                server_hello.cert_request = True
            elif hs_type == HS_SERVER_HELLO_DONE:
                return server_hello
    except socket.timeout:
        return server_hello or Failure("timeout")
    except ConnectionResetError:
        return server_hello or Failure("reset")
    except ParseError as e:
        return Failure(f"malformed: {e}")
    except OSError as e:
        return server_hello or Failure(f"io: {e.strerror or e}")
    finally:
        sock.close()
