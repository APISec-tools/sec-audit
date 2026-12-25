"""Build raw TLS ClientHello records.

We never finish a handshake: we only need the server's first reply, so the
x25519 key share is 32 random bytes and no private key exists.
"""

from __future__ import annotations

import ipaddress
import os
import struct
from collections.abc import Iterable, Sequence

from .constants import (
    LEGACY_GROUPS,
    SIGNATURE_ALGORITHMS,
    SSL3,
    TLS10,
    TLS12,
    TLS13,
    TLS13_DEFAULT_GROUPS,
    TLS_EMPTY_RENEGOTIATION_INFO_SCSV,
    X25519,
)

CONTENT_HANDSHAKE = 22
HS_CLIENT_HELLO = 1

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIGNATURE_ALGORITHMS = 13
EXT_PADDING = 21
EXT_SUPPORTED_VERSIONS = 43
EXT_PSK_KEY_EXCHANGE_MODES = 45
EXT_KEY_SHARE = 51

# Compression methods (RFC 3749 for DEFLATE, RFC 3943 for LZS)
COMPRESSION_NULL = 0
COMPRESSION_DEFLATE = 1
COMPRESSION_LZS = 64
# What the renegotiation / compression probe offers. A client lists methods most
# preferred first (RFC 5246, section 7.4.1.2) and a server may follow that order:
# keep the compression methods ahead of null, or a server that would compress may
# pick null and the check miss it. Null must stay in the list (RFC 5246 requires it).
COMPRESSION_OFFERED = (COMPRESSION_DEFLATE, COMPRESSION_LZS, COMPRESSION_NULL)


def u8(n: int) -> bytes:
    return struct.pack("!B", n)


def u16(n: int) -> bytes:
    return struct.pack("!H", n)


def u24(n: int) -> bytes:
    return struct.pack("!I", n)[1:]


def vec8(data: bytes) -> bytes:
    return u8(len(data)) + data


def vec16(data: bytes) -> bytes:
    return u16(len(data)) + data


def u16_list(values: Iterable[int]) -> bytes:
    return b"".join(u16(v) for v in values)


def ext(ext_type: int, body: bytes) -> bytes:
    return u16(ext_type) + vec16(body)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def ext_sni(host: str) -> bytes:
    name = host.encode("idna")
    entry = u8(0) + vec16(name)  # name_type host_name
    return ext(EXT_SERVER_NAME, vec16(entry))


def ext_supported_groups(groups: Sequence[int]) -> bytes:
    return ext(EXT_SUPPORTED_GROUPS, vec16(u16_list(groups)))


def ext_ec_point_formats() -> bytes:
    return ext(EXT_EC_POINT_FORMATS, vec8(b"\x00"))  # uncompressed


def ext_signature_algorithms() -> bytes:
    return ext(EXT_SIGNATURE_ALGORITHMS, vec16(u16_list(SIGNATURE_ALGORITHMS)))


def ext_supported_versions(versions: Sequence[int]) -> bytes:
    return ext(EXT_SUPPORTED_VERSIONS, vec8(u16_list(versions)))


def ext_psk_key_exchange_modes() -> bytes:
    return ext(EXT_PSK_KEY_EXCHANGE_MODES, vec8(b"\x01"))  # psk_dhe_ke


def ext_key_share(shares: Sequence[tuple[int, bytes]]) -> bytes:
    entries = b"".join(u16(g) + vec16(k) for g, k in shares)
    return ext(EXT_KEY_SHARE, vec16(entries))


def build_client_hello(
    version: int,
    ciphers: Sequence[int],
    host: str | None,
    groups: Sequence[int] | None = None,
    key_share_groups: Sequence[int] | None = None,
    compression: Sequence[int] = (COMPRESSION_NULL,),
) -> bytes:
    """Return a complete ClientHello TLS record.

    version: the protocol to offer. TLS13 offers only TLS 1.3 via
             supported_versions; lower values set client_version directly.
    groups: supported_groups to list (defaults depend on the version).
    key_share_groups: TLS 1.3 only. Groups to send a key share for; only
             x25519 gets a share (random bytes). Empty list = no shares,
             which makes a supporting server answer with HelloRetryRequest.
    compression: TLS <= 1.2 only. Compression methods to offer, in order. A TLS
             1.3 hello always offers null only (RFC 9846, section 4.2.2).
    """
    tls13 = version == TLS13
    methods = [COMPRESSION_NULL] if tls13 else list(compression)
    if not methods or not all(0 <= m <= 255 for m in methods):
        raise ValueError("compression methods are 1 to 255 single bytes")
    client_version = TLS12 if tls13 else version
    session_id = os.urandom(32) if tls13 else b""

    suites = list(ciphers)
    if not tls13:
        suites.append(TLS_EMPTY_RENEGOTIATION_INFO_SCSV)

    extensions = b""
    if version != SSL3:  # SSL 3.0 (RFC 6101) defines no hello extensions
        if host and not is_ip(host):
            extensions += ext_sni(host)
        if tls13:
            offered = list(groups) if groups is not None else TLS13_DEFAULT_GROUPS
            shares_for = [X25519] if key_share_groups is None else list(key_share_groups)
            shares = [(g, os.urandom(32)) for g in shares_for if g == X25519 and g in offered]
            extensions += ext_supported_groups(offered)
            extensions += ext_signature_algorithms()
            extensions += ext_supported_versions([TLS13])
            extensions += ext_psk_key_exchange_modes()
            extensions += ext_key_share(shares)
        else:
            extensions += ext_supported_groups(groups if groups is not None else LEGACY_GROUPS)
            extensions += ext_ec_point_formats()
            if version >= TLS12:
                extensions += ext_signature_algorithms()

    body = (
        u16(client_version)
        + os.urandom(32)
        + vec8(session_id)
        + vec16(u16_list(suites))
        + vec8(bytes(methods))
    )

    # At least one TLS implementation hangs on a ClientHello record of 256..511
    # bytes (RFC 7685 section 4; OpenSSL 1.0.1g calls it the "TLS hang bug").
    # Pad those up to 512 with the padding extension, as OpenSSL does.
    # https://www.rfc-editor.org/rfc/rfc7685#section-4
    if extensions:
        hs_len = len(body) + 2 + len(extensions)
        if 256 <= hs_len + 4 < 512:
            pad = 512 - (hs_len + 4) - 4
            extensions += ext(EXT_PADDING, b"\x00" * max(pad, 0))
        body += vec16(extensions)

    handshake = u8(HS_CLIENT_HELLO) + u24(len(body)) + body
    record_version = SSL3 if version == SSL3 else TLS10
    return u8(CONTENT_HANDSHAKE) + u16(record_version) + vec16(handshake)
