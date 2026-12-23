"""Protocol versions, cipher suites and named groups, with security classification."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

# --- Protocol versions ------------------------------------------------------

SSL3 = 0x0300
TLS10 = 0x0301
TLS11 = 0x0302
TLS12 = 0x0303
TLS13 = 0x0304

VERSION_NAMES = {
    SSL3: "SSL 3.0",
    TLS10: "TLS 1.0",
    TLS11: "TLS 1.1",
    TLS12: "TLS 1.2",
    TLS13: "TLS 1.3",
}
LEGACY_VERSIONS = (SSL3, TLS10, TLS11, TLS12)
ALL_VERSIONS = (SSL3, TLS10, TLS11, TLS12, TLS13)
DEPRECATED_VERSIONS = (SSL3, TLS10, TLS11)


def version_name(v: int) -> str:
    return VERSION_NAMES.get(v, f"0x{v:04x}")


# --- Cipher suites ----------------------------------------------------------


class Strength(StrEnum):
    INSECURE = "insecure"  # broken: must not be offered
    WEAK = "weak"          # works, but lacks forward secrecy or uses CBC
    STRONG = "strong"      # forward secret + AEAD


@dataclass(frozen=True, slots=True)
class Cipher:
    code: int
    name: str

    @property
    def tls13(self) -> bool:
        return 0x1301 <= self.code <= 0x1305

    @property
    def kex(self) -> str:
        if self.tls13:
            return "TLS13"
        return self.name.removeprefix("TLS_").split("_WITH_")[0]

    @property
    def forward_secret(self) -> bool:
        return self.tls13 or self.kex.startswith(("DHE_", "ECDHE_"))

    @property
    def anonymous(self) -> bool:
        return "anon" in self.kex

    @property
    def aead(self) -> bool:
        return any(m in self.name for m in ("_GCM_", "_CCM", "CHACHA20_POLY1305"))

    @property
    def cbc(self) -> bool:
        return "_CBC_" in self.name

    @property
    def triple_des(self) -> bool:
        return "3DES" in self.name

    @property
    def dhe(self) -> bool:
        return self.kex.startswith("DHE_")

    @property
    def insecure_reasons(self) -> list[str]:
        reasons = []
        bulk = self.name.split("_WITH_")[-1]
        if self.anonymous:
            reasons.append("anonymous (no authentication)")
        if bulk.startswith("NULL"):
            reasons.append("NULL encryption")
        if "EXPORT" in self.name:
            reasons.append("EXPORT grade")
        if "RC4" in self.name:
            reasons.append("RC4")
        if "RC2" in self.name:
            reasons.append("RC2")
        if ("_DES_" in self.name or "_DES40_" in self.name) and not self.triple_des:
            reasons.append("single DES")
        if self.triple_des:
            reasons.append("3DES (Sweet32)")
        if self.name.endswith("_MD5"):
            reasons.append("MD5 MAC")
        return reasons

    @property
    def strength(self) -> Strength:
        if self.insecure_reasons:
            return Strength.INSECURE
        if self.forward_secret and self.aead:
            return Strength.STRONG
        return Strength.WEAK


# IANA TLS cipher suite registry: the suites real servers negotiate.
# Left out: PSK, SRP and Kerberos suites (they need client credentials or
# tickets) and GOST suites (they need GOST server keys).
_CIPHER_TABLE = """
1301 TLS_AES_128_GCM_SHA256
1302 TLS_AES_256_GCM_SHA384
1303 TLS_CHACHA20_POLY1305_SHA256
1304 TLS_AES_128_CCM_SHA256
1305 TLS_AES_128_CCM_8_SHA256
C02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
C02C TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
C02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
C030 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
CCA8 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
CCA9 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
CCAA TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
CC13 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD
CC14 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_OLD
CC15 TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD
009E TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
009F TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
00A2 TLS_DHE_DSS_WITH_AES_128_GCM_SHA256
00A3 TLS_DHE_DSS_WITH_AES_256_GCM_SHA384
C0AC TLS_ECDHE_ECDSA_WITH_AES_128_CCM
C0AD TLS_ECDHE_ECDSA_WITH_AES_256_CCM
C0AE TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8
C0AF TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8
C09E TLS_DHE_RSA_WITH_AES_128_CCM
C09F TLS_DHE_RSA_WITH_AES_256_CCM
C0A2 TLS_DHE_RSA_WITH_AES_128_CCM_8
C0A3 TLS_DHE_RSA_WITH_AES_256_CCM_8
C05C TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256
C05D TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384
C060 TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256
C061 TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384
C052 TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256
C053 TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384
C086 TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256
C087 TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384
C08A TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256
C08B TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384
C07C TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256
C07D TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384
C023 TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
C024 TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
C027 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
C028 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
C009 TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
C00A TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
C013 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
C014 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
C072 TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256
C073 TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384
C076 TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256
C077 TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384
0067 TLS_DHE_RSA_WITH_AES_128_CBC_SHA256
006B TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
0040 TLS_DHE_DSS_WITH_AES_128_CBC_SHA256
006A TLS_DHE_DSS_WITH_AES_256_CBC_SHA256
0033 TLS_DHE_RSA_WITH_AES_128_CBC_SHA
0039 TLS_DHE_RSA_WITH_AES_256_CBC_SHA
0032 TLS_DHE_DSS_WITH_AES_128_CBC_SHA
0038 TLS_DHE_DSS_WITH_AES_256_CBC_SHA
0045 TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA
0088 TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA
0044 TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA
0087 TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA
00BE TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256
00C4 TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256
009A TLS_DHE_RSA_WITH_SEED_CBC_SHA
0099 TLS_DHE_DSS_WITH_SEED_CBC_SHA
009C TLS_RSA_WITH_AES_128_GCM_SHA256
009D TLS_RSA_WITH_AES_256_GCM_SHA384
C09C TLS_RSA_WITH_AES_128_CCM
C09D TLS_RSA_WITH_AES_256_CCM
C0A0 TLS_RSA_WITH_AES_128_CCM_8
C0A1 TLS_RSA_WITH_AES_256_CCM_8
C050 TLS_RSA_WITH_ARIA_128_GCM_SHA256
C051 TLS_RSA_WITH_ARIA_256_GCM_SHA384
C07A TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256
C07B TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384
003C TLS_RSA_WITH_AES_128_CBC_SHA256
003D TLS_RSA_WITH_AES_256_CBC_SHA256
002F TLS_RSA_WITH_AES_128_CBC_SHA
0035 TLS_RSA_WITH_AES_256_CBC_SHA
C03C TLS_RSA_WITH_ARIA_128_CBC_SHA256
C03D TLS_RSA_WITH_ARIA_256_CBC_SHA384
0041 TLS_RSA_WITH_CAMELLIA_128_CBC_SHA
0084 TLS_RSA_WITH_CAMELLIA_256_CBC_SHA
00BA TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256
00C0 TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256
0096 TLS_RSA_WITH_SEED_CBC_SHA
0007 TLS_RSA_WITH_IDEA_CBC_SHA
C02D TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256
C02E TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384
C031 TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256
C032 TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384
C025 TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256
C026 TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384
C029 TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256
C02A TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384
C004 TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA
C005 TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA
C00E TLS_ECDH_RSA_WITH_AES_128_CBC_SHA
C00F TLS_ECDH_RSA_WITH_AES_256_CBC_SHA
00A0 TLS_DH_RSA_WITH_AES_128_GCM_SHA256
00A1 TLS_DH_RSA_WITH_AES_256_GCM_SHA384
00A4 TLS_DH_DSS_WITH_AES_128_GCM_SHA256
00A5 TLS_DH_DSS_WITH_AES_256_GCM_SHA384
003E TLS_DH_DSS_WITH_AES_128_CBC_SHA256
003F TLS_DH_RSA_WITH_AES_128_CBC_SHA256
0068 TLS_DH_DSS_WITH_AES_256_CBC_SHA256
0069 TLS_DH_RSA_WITH_AES_256_CBC_SHA256
0030 TLS_DH_DSS_WITH_AES_128_CBC_SHA
0031 TLS_DH_RSA_WITH_AES_128_CBC_SHA
0036 TLS_DH_DSS_WITH_AES_256_CBC_SHA
0037 TLS_DH_RSA_WITH_AES_256_CBC_SHA
0042 TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA
0043 TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA
0085 TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA
0086 TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA
0097 TLS_DH_DSS_WITH_SEED_CBC_SHA
0098 TLS_DH_RSA_WITH_SEED_CBC_SHA
C008 TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA
C012 TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
0016 TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
0013 TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA
000A TLS_RSA_WITH_3DES_EDE_CBC_SHA
C003 TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA
C00D TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA
000D TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA
0010 TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA
C007 TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
C011 TLS_ECDHE_RSA_WITH_RC4_128_SHA
0066 TLS_DHE_DSS_WITH_RC4_128_SHA
0005 TLS_RSA_WITH_RC4_128_SHA
0004 TLS_RSA_WITH_RC4_128_MD5
C002 TLS_ECDH_ECDSA_WITH_RC4_128_SHA
C00C TLS_ECDH_RSA_WITH_RC4_128_SHA
0015 TLS_DHE_RSA_WITH_DES_CBC_SHA
0012 TLS_DHE_DSS_WITH_DES_CBC_SHA
0009 TLS_RSA_WITH_DES_CBC_SHA
000C TLS_DH_DSS_WITH_DES_CBC_SHA
000F TLS_DH_RSA_WITH_DES_CBC_SHA
0062 TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA
0063 TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA
0064 TLS_RSA_EXPORT1024_WITH_RC4_56_SHA
0065 TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA
0003 TLS_RSA_EXPORT_WITH_RC4_40_MD5
0006 TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5
0008 TLS_RSA_EXPORT_WITH_DES40_CBC_SHA
000B TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA
000E TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA
0011 TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA
0014 TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA
0017 TLS_DH_anon_EXPORT_WITH_RC4_40_MD5
0018 TLS_DH_anon_WITH_RC4_128_MD5
0019 TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA
001A TLS_DH_anon_WITH_DES_CBC_SHA
001B TLS_DH_anon_WITH_3DES_EDE_CBC_SHA
0034 TLS_DH_anon_WITH_AES_128_CBC_SHA
003A TLS_DH_anon_WITH_AES_256_CBC_SHA
006C TLS_DH_anon_WITH_AES_128_CBC_SHA256
006D TLS_DH_anon_WITH_AES_256_CBC_SHA256
00A6 TLS_DH_anon_WITH_AES_128_GCM_SHA256
00A7 TLS_DH_anon_WITH_AES_256_GCM_SHA384
0046 TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA
0089 TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA
009B TLS_DH_anon_WITH_SEED_CBC_SHA
C015 TLS_ECDH_anon_WITH_NULL_SHA
C016 TLS_ECDH_anon_WITH_RC4_128_SHA
C017 TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA
C018 TLS_ECDH_anon_WITH_AES_128_CBC_SHA
C019 TLS_ECDH_anon_WITH_AES_256_CBC_SHA
0001 TLS_RSA_WITH_NULL_MD5
0002 TLS_RSA_WITH_NULL_SHA
003B TLS_RSA_WITH_NULL_SHA256
C001 TLS_ECDH_ECDSA_WITH_NULL_SHA
C006 TLS_ECDHE_ECDSA_WITH_NULL_SHA
C00B TLS_ECDH_RSA_WITH_NULL_SHA
C010 TLS_ECDHE_RSA_WITH_NULL_SHA
"""


def _parse_table(table: str) -> dict[int, Cipher]:
    out: dict[int, Cipher] = {}
    for line in table.strip().splitlines():
        code, name = line.split()
        out[int(code, 16)] = Cipher(int(code, 16), name)
    return out


CIPHERS: dict[int, Cipher] = _parse_table(_CIPHER_TABLE)
TLS13_CIPHERS: list[Cipher] = [c for c in CIPHERS.values() if c.tls13]
LEGACY_CIPHERS: list[Cipher] = [c for c in CIPHERS.values() if not c.tls13]

# Signals secure renegotiation support (RFC 5746, section 3.3).
TLS_EMPTY_RENEGOTIATION_INFO_SCSV = 0x00FF


def cipher_by_code(code: int) -> Cipher:
    return CIPHERS.get(code) or Cipher(code, f"UNKNOWN_0x{code:04X}")


# --- Named groups (key exchange) -------------------------------------------


@dataclass(frozen=True, slots=True)
class Group:
    code: int
    name: str
    pqc: bool = False
    obsolete: bool = False  # pre-standard draft codepoint
    bits: int | None = None  # for FFDHE


GROUPS: list[Group] = [
    # Post-quantum hybrids and pure ML-KEM
    Group(0x11EC, "X25519MLKEM768", pqc=True),
    Group(0x11EB, "SecP256r1MLKEM768", pqc=True),
    Group(0x11ED, "SecP384r1MLKEM1024", pqc=True),
    Group(0x0200, "MLKEM512", pqc=True),
    Group(0x0201, "MLKEM768", pqc=True),
    Group(0x0202, "MLKEM1024", pqc=True),
    Group(0x6399, "X25519Kyber768Draft00", pqc=True, obsolete=True),
    # Classical elliptic curves
    Group(0x001D, "x25519"),
    Group(0x001E, "x448"),
    Group(0x0017, "secp256r1"),
    Group(0x0018, "secp384r1"),
    Group(0x0019, "secp521r1"),
    # Finite-field Diffie-Hellman (RFC 7919)
    Group(0x0100, "ffdhe2048", bits=2048),
    Group(0x0101, "ffdhe3072", bits=3072),
    Group(0x0102, "ffdhe4096", bits=4096),
]
GROUPS_BY_CODE = {g.code: g for g in GROUPS}

# Groups offered in normal (non group-probing) hellos.
TLS13_DEFAULT_GROUPS = [0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101]
# For TLS <= 1.2: no FFDHE codepoints, because RFC 7919 makes a server refuse
# its own custom DHE parameters when the client lists FFDHE groups it lacks.
LEGACY_GROUPS = [
    0x001D, 0x0017, 0x0018, 0x0019, 0x001E,
    0x0015,  # secp224r1
    0x0013,  # secp192r1
    0x001A, 0x001B, 0x001C,  # brainpool P256/P384/P512
]

X25519 = 0x001D


# --- Mozilla Server Side TLS ------------------------------------------------
# Guideline 6.0, https://docs.tlsref.org/server-side-tls.html
# (machine-readable: https://data.tlsref.org/guidelines/6.0.json).
# Intermediate = TLS 1.2 + 1.3; Modern = TLS 1.3 only. Lists are in Mozilla's order.

MOZILLA_VERSION = "6.0"
MOZILLA_URL = "https://docs.tlsref.org/server-side-tls.html"
MOZILLA_TLS13 = (0x1301, 0x1302, 0x1303)
MOZILLA_TLS12 = (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8)
MOZILLA_GROUPS = (0x11EC, 0x001D, 0x0017, 0x0018)  # X25519MLKEM768, x25519, P-256, P-384


def group_by_code(code: int) -> Group:
    return GROUPS_BY_CODE.get(code) or Group(code, f"0x{code:04x}")


SIGNATURE_ALGORITHMS = [
    0x0403, 0x0503, 0x0603,  # ecdsa_secp{256,384,521}r1_sha*
    0x0807, 0x0808,          # ed25519, ed448
    0x0804, 0x0805, 0x0806,  # rsa_pss_rsae_sha*
    0x0809, 0x080A, 0x080B,  # rsa_pss_pss_sha*
    0x0401, 0x0501, 0x0601,  # rsa_pkcs1_sha*
    0x0402, 0x0502, 0x0602,  # dsa_sha* (legacy)
    0x0201, 0x0203, 0x0202,  # sha1 variants (legacy servers)
]

ALERT_DESCRIPTIONS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    40: "handshake_failure", 42: "bad_certificate", 47: "illegal_parameter",
    50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
    90: "user_canceled", 109: "missing_extension", 110: "unsupported_extension",
    112: "unrecognized_name", 120: "no_application_protocol",
}
