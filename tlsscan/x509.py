"""Read the fields tlsscan checks from a DER-encoded X.509 certificate.

A minimal DER reader, standard library only. It does not verify signatures:
trust is decided by OpenSSL in the scanner. The certificate comes from the
scanned server, so the reader checks every length against the buffer, and any
malformed input raises X509Error and nothing else. Every string kept for the
report goes through clean_server_text, like the HTTP headers.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .constants import (
    CURVE_BITS,
    CURVES,
    HASH_OIDS,
    KEY_ALGORITHMS,
    RSASSA_PSS,
    SIGNATURE_OIDS,
)
from .text import clean_server_text, truncate

# Universal tags
_BOOLEAN, _INTEGER, _BIT_STRING, _OCTET_STRING, _NULL, _OID = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
_UTF8, _PRINTABLE, _T61, _IA5, _UTC_TIME, _GEN_TIME = 0x0C, 0x13, 0x14, 0x16, 0x17, 0x18
_UNIVERSAL, _BMP = 0x1C, 0x1E
_SEQUENCE, _SET = 0x30, 0x31
# Context tags inside TBSCertificate and GeneralName
_VERSION, _EXTENSIONS = 0xA0, 0xA3
_DNS_NAME, _IP_ADDRESS = 0x82, 0x87

_SAN_OID = "2.5.29.17"
_NAME_ATTRS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
               "2.5.4.7": "L", "2.5.4.8": "ST"}
NAME_ATTRIBUTES = tuple(_NAME_ATTRS.values())  # the name attributes CertInfo keeps
# A DNS name has at most 253 characters (RFC 1035), so no valid name is ever cut
# before host-name matching. Longer, invalid ones are cut and cannot match.
_MAX_DNS_NAME = 255
# Encoded object identifiers longer than this are refused. The longest in common
# use, such as 2.25.<128-bit UUID> or private-enterprise arcs, take under 40 bytes;
# 64 bytes print as at most about 155 characters.
_MAX_OID_BYTES = 64
# RSA public exponents larger than this are not stored (see _public_key).
_MAX_EXPONENT_BITS = 64


class X509Error(ValueError):
    """The bytes are not a certificate tlsscan can read."""


@dataclass
class CertInfo:
    subject: str                 # "CN=example.com, O=Example", cleaned
    issuer: str
    subject_cn: str
    subject_org: str
    san_dns: list[str] = field(default_factory=list)
    san_ip: list[str] = field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None
    key_type: str = ""           # RSA, EC, Ed25519, DSA, RSA-PSS, or a dotted OID
    key_bits: int | None = None
    curve: str | None = None     # EC only: OpenSSL short name, or a dotted OID
    key_exponent: int | None = None  # RSA only: public exponent, None if over 64 bits
    # RSA only: the exponent is over 64 bits (key_exponent is None) and even or negative
    bad_huge_exponent: bool = False
    sig_alg: str = ""            # OpenSSL name, or a dotted OID
    serial: str = ""
    sha256: str = ""
    self_issued: bool = False    # subject and issuer are the same name
    # First value of each subject attribute in NAME_ATTRIBUTES ("OU" -> "WSO2"), cleaned
    subject_attrs: dict[str, str] = field(default_factory=dict)

    @property
    def lifespan_days(self) -> float:
        return (self.not_after - self.not_before).total_seconds() / 86400

    def days_left(self, now: datetime) -> int:
        """Whole days until notAfter, rounded up (so 'in 1 day' means within a day);
        zero or negative once expired."""
        return math.ceil((self.not_after - now).total_seconds() / 86400)

    def key_label(self) -> str:
        if self.key_type == "EC":
            return f"EC {self.curve}" + (f" ({self.key_bits} bits)" if self.key_bits else "")
        if self.key_bits and self.key_type in ("RSA", "RSA-PSS", "DSA"):
            return f"{self.key_type} {self.key_bits} bits"
        return self.key_type


# --- DER reader -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _TLV:
    tag: int
    value: bytes   # content octets
    raw: bytes     # the whole encoding, tag and length included


def _read(data: bytes, pos: int = 0) -> tuple[_TLV, int]:
    if pos + 2 > len(data):
        raise X509Error("truncated")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise X509Error("high tag numbers are not used in certificates")
    length = data[pos + 1]
    start = pos + 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise X509Error("bad length (indefinite or over 4 bytes)")
        if start + n > len(data):
            raise X509Error("truncated length")
        length = int.from_bytes(data[start:start + n], "big")
        start += n
    end = start + length
    if end > len(data):
        raise X509Error("truncated value")
    return _TLV(tag, data[start:end], data[pos:end]), end


def _one(data: bytes, tag: int) -> _TLV:
    """Exactly one TLV filling `data`, with the given tag."""
    tlv, end = _read(data)
    if end != len(data):
        raise X509Error("trailing bytes")
    return _expect(tlv, tag)


def _children(data: bytes) -> list[_TLV]:
    out, pos = [], 0
    while pos < len(data):
        tlv, pos = _read(data, pos)
        out.append(tlv)
    return out


def _expect(tlv: _TLV, tag: int) -> _TLV:
    if tlv.tag != tag:
        raise X509Error(f"expected tag 0x{tag:02x}, got 0x{tlv.tag:02x}")
    return tlv


def _take(items: list[_TLV], i: int, tag: int) -> _TLV:
    if i >= len(items):
        raise X509Error("missing field")
    return _expect(items[i], tag)


def _oid(value: bytes) -> str:
    """Dotted form of an object identifier. Real ones are short; an unknown one is
    shown in the report as it is, so a longer encoding is refused."""
    if not value or value[-1] & 0x80:
        raise X509Error("bad object identifier")
    if len(value) > _MAX_OID_BYTES:
        raise X509Error(f"object identifier over {_MAX_OID_BYTES} bytes")
    parts, n = [], 0
    for b in value:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    first = parts[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(map(str, head + parts[1:]))


def _int(value: bytes) -> int:
    if not value:
        raise X509Error("empty integer")
    return int.from_bytes(value, "big", signed=True)


def _string(tlv: _TLV) -> str:
    codec = {_UTF8: "utf-8", _BMP: "utf-16-be", _UNIVERSAL: "utf-32-be"}.get(tlv.tag, "latin-1")
    return tlv.value.decode(codec, errors="replace")


_UTC_RE = re.compile(rb"\d{12}Z")
_GEN_RE = re.compile(rb"\d{14}Z")


def _time(tlv: _TLV) -> datetime:
    v = tlv.value
    if tlv.tag == _UTC_TIME and _UTC_RE.fullmatch(v):
        yy = int(v[:2])
        digits = (b"19" if yy >= 50 else b"20") + v[:12]  # RFC 5280, 4.1.2.5.1
    elif tlv.tag == _GEN_TIME and _GEN_RE.fullmatch(v):
        digits = v[:14]
    else:
        raise X509Error("bad time")
    d = digits.decode("ascii")
    try:
        return datetime(int(d[:4]), int(d[4:6]), int(d[6:8]), int(d[8:10]), int(d[10:12]),
                        int(d[12:14]), tzinfo=UTC)
    except ValueError as e:
        raise X509Error(f"bad time: {e}") from e


def _name(tlv: _TLV) -> tuple[str, dict[str, str]]:
    """Display string ("CN=x, O=y") and the first value of each known attribute."""
    parts, first = [], {}
    for rdn in _children(_expect(tlv, _SEQUENCE).value):
        for atv in _children(_expect(rdn, _SET).value):
            items = _children(_expect(atv, _SEQUENCE).value)
            key = _NAME_ATTRS.get(_oid(_take(items, 0, _OID).value))
            if key is None or len(items) < 2:
                continue
            value = clean_server_text(_string(items[1]))
            first.setdefault(key, value)
            parts.append(f"{key}={value}")
    return truncate(", ".join(parts)), first  # values are cleaned already


@dataclass(frozen=True, slots=True)
class _Key:
    kind: str
    bits: int | None = None
    curve: str | None = None
    exponent: int | None = None
    bad_huge_exponent: bool = False


def _public_key(spki: _TLV) -> _Key:
    items = _children(_expect(spki, _SEQUENCE).value)
    alg = _children(_take(items, 0, _SEQUENCE).value)
    oid = _oid(_take(alg, 0, _OID).value)
    bits_tlv = _take(items, 1, _BIT_STRING).value
    key = bits_tlv[1:] if bits_tlv else b""
    kind = KEY_ALGORITHMS.get(oid, oid)
    if kind in ("RSA", "RSA-PSS"):
        # RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        rsa = _children(_one(key, _SEQUENCE).value)
        modulus = _int(_take(rsa, 0, _INTEGER).value)
        exponent = _int(_take(rsa, 1, _INTEGER).value)
        # A real exponent is small (65537). A huge one is kept as unknown: it would
        # reach the JSON report, and Python refuses to print integers of over 4300
        # digits. Whether it can be valid at all (odd, positive) is kept.
        if exponent.bit_length() > _MAX_EXPONENT_BITS:
            return _Key(kind, modulus.bit_length(),
                        bad_huge_exponent=exponent < 0 or exponent % 2 == 0)
        return _Key(kind, modulus.bit_length(), exponent=exponent)
    if kind == "EC":
        if len(alg) < 2:
            raise X509Error("EC key without parameters")
        if alg[1].tag == _SEQUENCE:
            # Explicit ECParameters (version, fieldID, curve, base, order, ...): the
            # key size is the size of the group order.
            params = _children(alg[1].value)
            return _Key(kind, _int(_take(params, 4, _INTEGER).value).bit_length(),
                        "explicit parameters")
        if alg[1].tag != _OID:
            return _Key(kind, None, "explicit parameters")
        curve_oid = _oid(alg[1].value)
        curve = CURVES.get(curve_oid, curve_oid)
        return _Key(kind, CURVE_BITS.get(curve), curve)
    if kind == "DSA" and len(alg) >= 2 and alg[1].tag == _SEQUENCE:
        p = _children(alg[1].value)
        return _Key(kind, _int(_take(p, 0, _INTEGER).value).bit_length())
    return _Key(kind)


def _subject_alt_names(extensions: _TLV) -> tuple[list[str], list[str]]:
    dns, ips = [], []
    for ext in _children(_one(extensions.value, _SEQUENCE).value):
        items = _children(_expect(ext, _SEQUENCE).value)
        if _oid(_take(items, 0, _OID).value) != _SAN_OID:
            continue
        value = _expect(items[-1], _OCTET_STRING).value
        for gn in _children(_one(value, _SEQUENCE).value):
            if gn.tag == _DNS_NAME:
                dns.append(clean_server_text(gn.value.decode("latin-1"), limit=_MAX_DNS_NAME))
            elif gn.tag == _IP_ADDRESS and len(gn.value) in (4, 16):
                ips.append(str(ipaddress.ip_address(gn.value)))
    return dns, ips


def _signature_name(alg: list[_TLV]) -> str:
    oid = _oid(_take(alg, 0, _OID).value)
    if oid != RSASSA_PSS:
        return SIGNATURE_OIDS.get(oid, oid)
    # RSASSA-PSS-params: [0] hashAlgorithm, SHA-1 when absent (RFC 4055, 3.1)
    hash_name = "SHA-1"
    if len(alg) > 1 and alg[1].tag == _SEQUENCE:
        for item in _children(alg[1].value):
            if item.tag == 0xA0:
                h = _oid(_take(_children(_one(item.value, _SEQUENCE).value), 0, _OID).value)
                hash_name = HASH_OIDS.get(h, h)
    return f"RSASSA-PSS with {hash_name}"


def parse_certificate(der: bytes) -> CertInfo:
    try:
        return _parse(der)
    except X509Error:
        raise
    except (ValueError, IndexError, OverflowError) as e:  # belt and braces
        raise X509Error(f"malformed certificate: {e}") from e


def _parse(der: bytes) -> CertInfo:
    cert = _children(_one(der, _SEQUENCE).value)
    tbs = _children(_take(cert, 0, _SEQUENCE).value)
    sig = _children(_take(cert, 1, _SEQUENCE).value)
    sig_alg = _signature_name(sig)

    i = 1 if tbs and tbs[0].tag == _VERSION else 0
    serial = _take(tbs, i, _INTEGER).value
    _take(tbs, i + 1, _SEQUENCE)  # signature algorithm, repeated inside the TBS
    issuer_tlv = _take(tbs, i + 2, _SEQUENCE)
    validity = _children(_take(tbs, i + 3, _SEQUENCE).value)
    subject_tlv = _take(tbs, i + 4, _SEQUENCE)
    spki = _take(tbs, i + 5, _SEQUENCE)
    if len(validity) != 2:
        raise X509Error("validity must hold two times")

    subject, subject_attrs = _name(subject_tlv)
    issuer, _ = _name(issuer_tlv)
    key = _public_key(spki)
    dns, ips = [], []
    for item in tbs[i + 6:]:
        if item.tag == _EXTENSIONS:
            dns, ips = _subject_alt_names(item)

    fingerprint = hashlib.sha256(der).hexdigest().upper()
    return CertInfo(
        subject=subject, issuer=issuer,
        subject_cn=subject_attrs.get("CN", ""), subject_org=subject_attrs.get("O", ""),
        san_dns=dns, san_ip=ips,
        not_before=_time(validity[0]), not_after=_time(validity[1]),
        key_type=key.kind, key_bits=key.bits, curve=key.curve, key_exponent=key.exponent,
        bad_huge_exponent=key.bad_huge_exponent,
        sig_alg=sig_alg,
        serial=serial.lstrip(b"\x00").hex().upper()[:80] or "00",
        sha256=":".join(fingerprint[j:j + 2] for j in range(0, len(fingerprint), 2)),
        self_issued=subject_tlv.raw == issuer_tlv.raw, subject_attrs=subject_attrs,
    )


# --- host name matching (RFC 9525) --------------------------------------------------


def _normalise(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError:
        return name


def _dns_match(pattern: str, host: str) -> bool:
    pattern = pattern.rstrip(".").lower()
    if "*" not in pattern:
        return pattern == host
    # Wildcard only as the whole left-most label, covering exactly one label, with
    # at least two labels after it (RFC 9525 6.3; CA/Browser Forum rules).
    if not pattern.startswith("*.") or "*" in pattern[2:] or "." not in pattern[2:]:
        return False
    label, _, rest = host.partition(".")
    return bool(label) and rest == pattern[2:]


def matches_hostname(name: str, cert: CertInfo) -> str | None:
    """'san' if a subjectAltName covers `name`, 'cn-only' if only the Common Name does."""
    try:
        ip = ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        if any(ipaddress.ip_address(x) == ip for x in cert.san_ip):
            return "san"
        return "cn-only" if cert.subject_cn.strip() == str(ip) else None
    host = _normalise(name)
    if any(_dns_match(p, host) for p in cert.san_dns):
        return "san"
    if cert.subject_cn and _dns_match(cert.subject_cn, host):
        return "cn-only"
    return None
