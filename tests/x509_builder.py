"""Build DER certificates for tests. No keys are needed: tlsscan's reader does not
check signatures, so the signature and public-key bytes are placeholders of the
right shape."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

RSA = "1.2.840.113549.1.1.1"
EC = "1.2.840.10045.2.1"
ED25519 = "1.3.101.112"
DSA = "1.2.840.10040.4.1"
P256, P384, P521 = "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35"
SHA256_RSA = "1.2.840.113549.1.1.11"
SHA384_RSA = "1.2.840.113549.1.1.12"
SHA1_RSA = "1.2.840.113549.1.1.5"
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
ECDSA_SHA384 = "1.2.840.10045.4.3.3"


def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray()
    for n in [parts[0] * 40 + parts[1], *parts[2:]]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def integer(n: int) -> bytes:
    return tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))


def name(cn: str | None = None, o: str | None = None, cn_tag: int = 0x0C) -> bytes:
    rdns = []
    if o is not None:
        rdns.append(tlv(0x31, seq(oid("2.5.4.10"), tlv(0x0C, o.encode()))))
    if cn is not None:
        value = cn.encode("utf-16-be") if cn_tag == 0x1E else cn.encode()
        rdns.append(tlv(0x31, seq(oid("2.5.4.3"), tlv(cn_tag, value))))
    return seq(*rdns)


def time(d: datetime, generalized: bool = False) -> bytes:
    if generalized or not 1950 <= d.year < 2050:
        return tlv(0x18, d.strftime("%Y%m%d%H%M%SZ").encode())
    return tlv(0x17, d.strftime("%y%m%d%H%M%SZ").encode())


def spki(kind: str = "rsa", size: int = 2048, curve: str = P256,
         exponent: int | None = 65537) -> bytes:
    """exponent=None leaves the RSA public exponent out (a malformed key)."""
    if kind == "rsa":
        modulus = (1 << (size - 1)) | 1
        key = seq(integer(modulus), *([] if exponent is None else [integer(exponent)]))
        return seq(seq(oid(RSA), tlv(0x05, b"")), tlv(0x03, b"\x00" + key))
    if kind == "ec":
        return seq(seq(oid(EC), oid(curve)), tlv(0x03, b"\x00\x04" + b"\x11" * 64))
    if kind == "ed25519":
        return seq(seq(oid(ED25519)), tlv(0x03, b"\x00" + b"\x22" * 32))
    if kind == "dsa":
        p = (1 << (size - 1)) | 1
        params = seq(integer(p), integer((1 << 159) | 1), integer(2))
        return seq(seq(oid(DSA), params), tlv(0x03, b"\x00" + integer(12345)))
    raise ValueError(kind)


def certificate(*, cn: str | None = "example.test", o: str | None = None,
                issuer: tuple[str | None, str | None] | None = ("Test CA", "Test"),
                san_dns=("example.test",), san_ip=(), not_before: datetime | None = None,
                days: float = 90, key: bytes | None = None, sig: str = SHA256_RSA,
                generalized: bool = False, cn_tag: int = 0x0C, extensions: bool = True,
                sig_params: bytes | None = None) -> bytes:
    """A DER certificate. issuer=None makes it self-issued (issuer = subject)."""
    params = tlv(0x05, b"") if sig_params is None else sig_params
    nb = not_before or datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=1)
    na = nb + timedelta(days=days)
    subject = name(cn, o, cn_tag)
    issuer_name = subject if issuer is None else name(*issuer)
    tbs = [tlv(0xA0, integer(2)), integer(0x1234ABCD), seq(oid(sig), params),
           issuer_name, seq(time(nb, generalized), time(na, generalized)), subject,
           key if key is not None else spki()]
    names = [tlv(0x82, d.encode("latin-1")) for d in san_dns]
    names += [tlv(0x87, ipaddress.ip_address(ip).packed) for ip in san_ip]
    if extensions and names:
        san = seq(oid("2.5.29.17"), tlv(0x04, seq(*names)))
        tbs.append(tlv(0xA3, seq(san)))
    return seq(seq(*tbs), seq(oid(sig), params), tlv(0x03, b"\x00" + b"\x33" * 64))


def explicit_ec_spki(order_bits: int) -> bytes:
    """An EC key whose curve is spelled out (ECParameters, RFC 3279 2.3.5) instead of
    named, with a group order of `order_bits` bits."""
    prime = (1 << (order_bits - 1)) | 1
    params = seq(integer(1), seq(oid("1.2.840.10045.1.1"), integer(prime)),  # prime field
                 seq(tlv(0x04, b"\x01"), tlv(0x04, b"\x02")),                 # curve a, b
                 tlv(0x04, b"\x04" + b"\x11" * 2 * (order_bits // 8)),        # base point
                 integer((1 << (order_bits - 1)) | 3), integer(1))            # order, cofactor
    return seq(seq(oid(EC), params), tlv(0x03, b"\x00\x04" + b"\x11" * 64))


RSA_PSS = "1.2.840.113549.1.1.10"
SHA256 = "2.16.840.1.101.3.4.2.1"


def pss_params(hash_oid: str | None) -> bytes:
    """RSASSA-PSS-params with the given hash, or empty (all defaults: SHA-1)."""
    if hash_oid is None:
        return seq()
    return seq(tlv(0xA0, seq(oid(hash_oid), tlv(0x05, b""))))
