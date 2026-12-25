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

# Intermediate certificate profile (same JSON): certificate_types ecdsa and rsa,
# certificate_curves, rsa_key_size, certificate_signatures, and the maximum and
# recommended certificate lifespan in days.
MOZILLA_CERT_CURVES = ("prime256v1", "secp384r1")
MOZILLA_RSA_KEY_SIZE = 2048
MOZILLA_CERT_SIGNATURES = ("sha256WithRSAEncryption", "ecdsa-with-SHA256",
                           "ecdsa-with-SHA384", "ecdsa-with-SHA512")
MOZILLA_MAX_CERT_LIFESPAN = 366
MOZILLA_RECOMMENDED_CERT_LIFESPAN = 90

# Start the expiry countdown (orange) this many days before notAfter.
CERT_EXPIRY_WARN_DAYS = 30

# HSTS max-age, in seconds. Below HSTS_MIN_AGE (tlsscan's own floor, 180 days) is
# orange. Mozilla's hsts_min_age (same JSON as above) is 2 years: between the two,
# the finding stays green and says so.
HSTS_MIN_AGE = 180 * 86400            # 15552000
MOZILLA_HSTS_MIN_AGE = 63072000       # 730 days


# --- X.509 object identifiers -----------------------------------------------
# Names follow OpenSSL's short names, which are also the names Mozilla's JSON uses.

KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
}

# Named curves: (OID, OpenSSL short name, field size in bits). All of SEC 2
# (1.3.132.0.x), ANSI X9.62 prime (1.2.840.10045.3.1.x) and characteristic-two
# (1.2.840.10045.3.0.x) curves, and the Brainpool curves (RFC 5639), so that every
# small curve is named and sized, not passed off as an unknown one.
_CURVE_TABLE = [
    # SEC 2 prime curves
    ("1.3.132.0.6", "secp112r1", 112), ("1.3.132.0.7", "secp112r2", 112),
    ("1.3.132.0.28", "secp128r1", 128), ("1.3.132.0.29", "secp128r2", 128),
    ("1.3.132.0.9", "secp160k1", 160), ("1.3.132.0.8", "secp160r1", 160),
    ("1.3.132.0.30", "secp160r2", 160), ("1.3.132.0.31", "secp192k1", 192),
    ("1.3.132.0.32", "secp224k1", 224), ("1.3.132.0.33", "secp224r1", 224),  # P-224
    ("1.3.132.0.10", "secp256k1", 256), ("1.3.132.0.34", "secp384r1", 384),  # P-384
    ("1.3.132.0.35", "secp521r1", 521),                                       # P-521
    # SEC 2 characteristic-two curves
    ("1.3.132.0.4", "sect113r1", 113), ("1.3.132.0.5", "sect113r2", 113),
    ("1.3.132.0.22", "sect131r1", 131), ("1.3.132.0.23", "sect131r2", 131),
    ("1.3.132.0.1", "sect163k1", 163), ("1.3.132.0.2", "sect163r1", 163),
    ("1.3.132.0.15", "sect163r2", 163), ("1.3.132.0.24", "sect193r1", 193),
    ("1.3.132.0.25", "sect193r2", 193), ("1.3.132.0.26", "sect233k1", 233),
    ("1.3.132.0.27", "sect233r1", 233), ("1.3.132.0.3", "sect239k1", 239),
    ("1.3.132.0.16", "sect283k1", 283), ("1.3.132.0.17", "sect283r1", 283),
    ("1.3.132.0.36", "sect409k1", 409), ("1.3.132.0.37", "sect409r1", 409),
    ("1.3.132.0.38", "sect571k1", 571), ("1.3.132.0.39", "sect571r1", 571),
    # X9.62 prime curves
    ("1.2.840.10045.3.1.1", "prime192v1", 192),  # P-192
    ("1.2.840.10045.3.1.2", "prime192v2", 192), ("1.2.840.10045.3.1.3", "prime192v3", 192),
    ("1.2.840.10045.3.1.4", "prime239v1", 239), ("1.2.840.10045.3.1.5", "prime239v2", 239),
    ("1.2.840.10045.3.1.6", "prime239v3", 239),
    ("1.2.840.10045.3.1.7", "prime256v1", 256),  # P-256
    # X9.62 characteristic-two curves
    ("1.2.840.10045.3.0.1", "c2pnb163v1", 163), ("1.2.840.10045.3.0.2", "c2pnb163v2", 163),
    ("1.2.840.10045.3.0.3", "c2pnb163v3", 163), ("1.2.840.10045.3.0.4", "c2pnb176v1", 176),
    ("1.2.840.10045.3.0.5", "c2tnb191v1", 191), ("1.2.840.10045.3.0.6", "c2tnb191v2", 191),
    ("1.2.840.10045.3.0.7", "c2tnb191v3", 191), ("1.2.840.10045.3.0.8", "c2onb191v4", 191),
    ("1.2.840.10045.3.0.9", "c2onb191v5", 191), ("1.2.840.10045.3.0.10", "c2pnb208w1", 208),
    ("1.2.840.10045.3.0.11", "c2tnb239v1", 239), ("1.2.840.10045.3.0.12", "c2tnb239v2", 239),
    ("1.2.840.10045.3.0.13", "c2tnb239v3", 239), ("1.2.840.10045.3.0.14", "c2onb239v4", 239),
    ("1.2.840.10045.3.0.15", "c2onb239v5", 239), ("1.2.840.10045.3.0.16", "c2pnb272w1", 272),
    ("1.2.840.10045.3.0.17", "c2pnb304w1", 304), ("1.2.840.10045.3.0.18", "c2tnb359v1", 359),
    ("1.2.840.10045.3.0.19", "c2pnb368w1", 368), ("1.2.840.10045.3.0.20", "c2tnb431r1", 431),
    # Brainpool (r1 and twisted t1)
    *((f"1.3.36.3.3.2.8.1.1.{arc + twisted}", f"brainpoolP{bits}{'t1' if twisted else 'r1'}",
       bits)
      for arc, bits in ((1, 160), (3, 192), (5, 224), (7, 256), (9, 320), (11, 384), (13, 512))
      for twisted in (0, 1)),
]
CURVES = {oid: name for oid, name, _ in _CURVE_TABLE}
CURVE_BITS = {name: bits for _, name, bits in _CURVE_TABLE}
# Elliptic-curve keys below this size give under 112-bit security (NIST SP 800-131A).
MIN_EC_KEY_BITS = 224

SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.3": "md4WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.3": "dsa-with-SHA1",
    "2.16.840.1.101.3.4.3.1": "dsa-with-SHA224",
    "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
    # Older OIW identifiers (1.3.14.3.2.x) for the same broken hashes
    "1.3.14.3.2.3": "md5WithRSA",
    "1.3.14.3.2.13": "dsaWithSHA",       # SHA-0
    "1.3.14.3.2.15": "shaWithRSASignature",  # SHA-0
    "1.3.14.3.2.27": "dsaWithSHA1",
    "1.3.14.3.2.29": "sha1WithRSA",
}
RSASSA_PSS = "1.2.840.113549.1.1.10"
# Hashes in RSASSA-PSS parameters; an absent hash means SHA-1 (RFC 4055, section 3.1).
HASH_OIDS = {
    "1.2.840.113549.2.2": "MD2",
    "1.2.840.113549.2.4": "MD4",
    "1.2.840.113549.2.5": "MD5",
    "1.3.14.3.2.26": "SHA-1",
    "2.16.840.1.101.3.4.2.4": "SHA-224",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
}
# Hashes broken by collisions, and the signatures that use them (SHA-0 too).
BROKEN_HASHES = ("MD2", "MD4", "MD5", "SHA-1")
BROKEN_SIGNATURES = frozenset({
    "md2WithRSAEncryption", "md4WithRSAEncryption", "md5WithRSAEncryption", "md5WithRSA",
    "sha1WithRSAEncryption", "sha1WithRSA", "shaWithRSASignature", "ecdsa-with-SHA1",
    "dsa-with-SHA1", "dsaWithSHA1", "dsaWithSHA",
    *(f"RSASSA-PSS with {h}" for h in BROKEN_HASHES),
})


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
