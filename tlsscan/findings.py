"""Turn a ScanResult into red / orange / green findings.

Each rule is a small function. To change a threshold or a severity, edit
the rule; RULES at the bottom lists them in report order.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from enum import IntEnum

from .constants import (
    BROKEN_SIGNATURES,
    CERT_EXPIRY_WARN_DAYS,
    DEPRECATED_VERSIONS,
    GROUPS_BY_CODE,
    HSTS_MIN_AGE,
    LEGACY_VERSIONS,
    MIN_EC_KEY_BITS,
    MOZILLA_CERT_CURVES,
    MOZILLA_CERT_SIGNATURES,
    MOZILLA_GROUPS,
    MOZILLA_HSTS_MIN_AGE,
    MOZILLA_MAX_CERT_LIFESPAN,
    MOZILLA_RECOMMENDED_CERT_LIFESPAN,
    MOZILLA_RSA_KEY_SIZE,
    MOZILLA_TLS12,
    MOZILLA_TLS13,
    MOZILLA_URL,
    MOZILLA_VERSION,
    TLS12,
    TLS13,
    Cipher,
    Strength,
    version_name,
)
from .hello import COMPRESSION_OFFERED
from .scanner import SECTIONS, ScanResult
from .x509 import CertInfo, matches_hostname


class Severity(IntEnum):
    OK = 0       # green
    COULD = 1    # orange: recommended hardening
    MUST = 2     # red: must change

    @property
    def label(self) -> str:
        return {0: "OK", 1: "Could change", 2: "Must change"}[self.value]

    @property
    def colour(self) -> str:
        return {0: "green", 1: "orange", 2: "red"}[self.value]


@dataclass
class Finding:
    id: str
    severity: Severity
    title: str
    detail: str = ""
    evidence: list[str] = field(default_factory=list)
    fix: str = ""
    # ProductFix objects from the knowledge base (see kb.annotate)
    product_fixes: list = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("product_fixes")  # rendered by report.to_json
        d["severity"] = self.severity.colour
        d["severity_label"] = self.severity.label
        return d


def _ciphers_where(result: ScanResult, pred, versions=None) -> list[tuple[int, Cipher]]:
    out = []
    for v, ciphers in sorted(result.ciphers.items(), reverse=True):
        if versions is not None and v not in versions:
            continue
        out.extend((v, c) for c in ciphers if pred(c))
    return out


def _evidence(pairs: list[tuple[int, Cipher]]) -> list[str]:
    return [f"{version_name(v)}: {c.name}" for v, c in pairs]


# --- Rules ------------------------------------------------------------------


def rule_legacy_protocols(r: ScanResult) -> Finding | None:
    if "versions" not in r.sections and "ciphers" not in r.sections:
        return None
    enabled = [v for v in DEPRECATED_VERSIONS if r.protocols.get(v)]
    if enabled:
        names = ", ".join(version_name(v) for v in enabled)
        return Finding(
            "legacy-protocols", Severity.MUST,
            f"Deprecated protocols enabled: {names}",
            "SSL 3.0 is deprecated by RFC 7568 and TLS 1.0 and 1.1 by RFC 8996. The current "
            "TLS best practice, RFC 9325 (BCP 195, section 3.1.1), says implementations MUST "
            "NOT negotiate them and MUST support TLS 1.2; Mozilla's guidelines also make "
            "TLS 1.2 the minimum.",
            [version_name(v) for v in enabled],
            "Allow only TLS 1.2 and TLS 1.3 in the server's TLS configuration.",
        )
    return Finding("legacy-protocols", Severity.OK,
                   "No deprecated protocols (SSL 3.0, TLS 1.0, TLS 1.1)")


def rule_tls12(r: ScanResult) -> Finding | None:
    if "versions" not in r.sections and "ciphers" not in r.sections:
        return None
    if r.protocols.get(TLS12):
        return Finding("tls12", Severity.OK, "TLS 1.2 supported")
    if r.tls13:
        return Finding(
            "tls12", Severity.OK, "TLS 1.3 only (TLS 1.2 disabled)",
            "Fine for modern clients; very old clients (pre-2018) will not connect.",
        )
    return Finding(
        "tls12", Severity.MUST, "Neither TLS 1.2 nor TLS 1.3 is supported",
        "Modern clients cannot connect securely.",
        fix="Enable TLS 1.2 and TLS 1.3.",
    )


def rule_tls13(r: ScanResult) -> Finding | None:
    if not r.sections & {"versions", "ciphers", "groups"}:
        return None
    if r.tls13:
        return Finding("tls13", Severity.OK, "TLS 1.3 supported")
    return Finding(
        "tls13", Severity.COULD, "TLS 1.3 not supported",
        "TLS 1.3 (RFC 9846, which replaced RFC 8446) removes static RSA and DH key "
        "exchange, so every handshake "
        "has forward secrecy, and needs one round trip less than TLS 1.2. The hybrid "
        "post-quantum groups such as X25519MLKEM768 are defined for TLS 1.3 only.",
        fix="Enable TLS 1.3 (OpenSSL 1.1.1+, Java 11+); upgrade the TLS stack if it lacks it.",
    )


def _legacy_hello_checked(r: ScanResult) -> bool | None:
    """Whether the renegotiation / compression hello applies: None when the versions
    test did not run, False for a TLS 1.3-only server (nothing to check)."""
    if "versions" not in r.sections:
        return None
    return any(r.protocols.get(v) for v in LEGACY_VERSIONS)


def rule_renegotiation(r: ScanResult) -> Finding | None:
    applies = _legacy_hello_checked(r)
    if applies is None:
        return None
    if not applies:
        return Finding("renegotiation", Severity.OK, "No renegotiation: TLS 1.3 only",
                       "TLS 1.3 has no renegotiation (RFC 9846).")
    if r.secure_renegotiation is None:
        return None  # see unknowns()
    if r.secure_renegotiation:
        return Finding("renegotiation", Severity.OK,
                       "Secure renegotiation supported (RFC 5746)")
    return Finding(
        "renegotiation", Severity.MUST,
        "Server does not signal secure renegotiation (RFC 5746)",
        "tlsscan's hello carried the renegotiation signal (TLS_EMPTY_RENEGOTIATION_INFO_SCSV) "
        "and the server's reply had no renegotiation_info extension, so the server does not "
        "support RFC 5746. Without it, renegotiation lets a man in the middle inject data "
        "at the start of the client's session (CVE-2009-3555). RFC 9325 (section 3.5) says "
        "TLS 1.2 servers MUST implement it and clients MUST abort the handshake without "
        "it, whether or not either side renegotiates; OpenSSL 3 clients refuse such "
        "servers by default. tlsscan does not attempt a renegotiation, "
        "so whether this server allows one was not tested.",
        [f"{version_name(_highest_legacy(r))}: no renegotiation_info in the ServerHello"],
        "Upgrade the TLS library or server: every maintained TLS stack supports RFC 5746. "
        "If an old load balancer or TLS proxy terminates TLS in front of the server, "
        "upgrade or replace it.",
    )


COMPRESSION_NAMES = {1: "DEFLATE", 64: "LZS"}


def rule_compression(r: ScanResult) -> Finding | None:
    applies = _legacy_hello_checked(r)
    if applies is None:
        return None
    if not applies:
        return Finding("compression", Severity.OK, "No TLS compression: TLS 1.3 only",
                       "TLS 1.3 has no compression (RFC 9846).")
    if r.compression is None or r.compression not in COMPRESSION_OFFERED:
        return None  # see unknowns()
    if r.compression == 0:
        return Finding("compression", Severity.OK, "TLS compression disabled")
    name = COMPRESSION_NAMES.get(r.compression, f"method {r.compression}")
    return Finding(
        "compression", Severity.MUST, f"TLS compression enabled ({name})",
        "The server chose to compress TLS records. An attacker who can make the client "
        "send chosen data next to a secret, such as a cookie, then learns the secret from "
        "the size of the encrypted records (CRIME, CVE-2012-4929). RFC 9325 (section 3.3) "
        "says TLS 1.2 deployments SHOULD NOT support TLS-level compression, and TLS 1.3 "
        "removed it.",
        [(f"{version_name(_highest_legacy(r))}: server chose {name} compression when offered "
          "DEFLATE, LZS and none")],
        "Disable TLS compression in the server's TLS configuration. With OpenSSL, do not "
        "clear SSL_OP_NO_COMPRESSION, which it sets by default; OpenSSL 3.2 and later do "
        "not compress at their default security level either.",
    )


def _highest_legacy(r: ScanResult) -> int:
    return next(v for v in reversed(LEGACY_VERSIONS) if r.protocols.get(v))


def rule_insecure_ciphers(r: ScanResult) -> Finding | None:
    if "ciphers" not in r.sections:
        return None
    bad = _ciphers_where(r, lambda c: c.strength == Strength.INSECURE and not c.triple_des)
    if bad:
        reasons = sorted({reason for _, c in bad for reason in c.insecure_reasons
                          if not reason.startswith("3DES")})
        return Finding(
            "insecure-ciphers", Severity.MUST,
            f"{len(bad)} insecure cipher suite(s) accepted",
            "Broken by design: " + ", ".join(reasons) + ".",
            _evidence(bad),
            "Remove them from the server's cipher list; keep only ECDHE suites with "
            "AES-GCM or ChaCha20-Poly1305.",
        )
    return Finding("insecure-ciphers", Severity.OK,
                   "No NULL, anonymous, EXPORT, RC4 or DES cipher suites")


def rule_3des(r: ScanResult) -> Finding | None:
    if "ciphers" not in r.sections:
        return None
    bad = _ciphers_where(r, lambda c: c.triple_des)
    if bad:
        return Finding(
            "3des", Severity.MUST, "3DES cipher suites accepted (Sweet32)",
            "3DES has a 64-bit block, so long connections can leak plaintext (Sweet32, "
            "CVE-2016-2183, https://sweet32.info/).",
            _evidence(bad),
            "Remove all `*_3DES_EDE_CBC_*` suites from the server's cipher list.",
        )
    return Finding("3des", Severity.OK, "No 3DES cipher suites")


def rule_forward_secrecy(r: ScanResult) -> Finding | None:
    if "ciphers" not in r.sections:
        return None
    bad = _ciphers_where(r, lambda c: not c.forward_secret)
    if bad:
        return Finding(
            "forward-secrecy", Severity.COULD,
            f"{len(bad)} cipher suite(s) without forward secrecy",
            "With static RSA/DH key exchange, anyone who later obtains the server's "
            "private key can decrypt recorded traffic.",
            _evidence(bad),
            "Keep only ECDHE suites; remove every `TLS_RSA_WITH_*` suite (Mozilla "
            "Intermediate also leaves out DHE).",
        )
    return Finding("forward-secrecy", Severity.OK,
                   "All cipher suites provide forward secrecy")


def rule_cbc(r: ScanResult) -> Finding | None:
    if "ciphers" not in r.sections:
        return None
    bad = _ciphers_where(
        r, lambda c: c.cbc and c.strength != Strength.INSECURE, versions={TLS12})
    if bad:
        return Finding(
            "cbc", Severity.COULD, f"{len(bad)} CBC-mode cipher suite(s) in TLS 1.2",
            "CBC suites have a history of padding-oracle attacks (e.g. Lucky13, "
            "CVE-2013-0169, https://www.isg.rhul.ac.uk/tls/Lucky13.html). "
            "AEAD suites (GCM, ChaCha20-Poly1305) have no CBC padding to attack.",
            _evidence(bad),
            "List only AEAD suites (AES-GCM, ChaCha20-Poly1305). Keep CBC only if you "
            "must serve very old clients.",
        )
    tls12 = r.ciphers.get(TLS12, [])
    if tls12 and all(c.aead for c in tls12):
        return Finding("cbc", Severity.OK, "TLS 1.2 uses AEAD cipher suites only")
    return None  # non-AEAD suites left are insecure ones, reported elsewhere


def rule_server_order(r: ScanResult) -> Finding | None:
    if "ciphers" not in r.sections:
        return None
    client_led, server_led, tested = [], [], False
    for v, pick in sorted(r.weak_first_pick.items(), reverse=True):
        suites = r.ciphers.get(v, [])
        mixed = any(c.strength == Strength.STRONG for c in suites) and \
            any(c.strength != Strength.STRONG for c in suites)
        if v == TLS13 or not mixed:
            continue  # nothing weaker to be steered to, or nothing strong to prefer
        tested = True
        if r.server_order.get(v) and suites[0].strength != Strength.STRONG:
            server_led.append(f"{version_name(v)}: server's first choice is {suites[0].name}")
        elif pick.strength != Strength.STRONG:
            client_led.append(f"{version_name(v)}: client listing weak suites first got {pick.name}")
    if server_led:
        return Finding(
            "server-order", Severity.COULD,
            "Server's own cipher order prefers a weaker suite",
            "The server enforces its cipher order, but that order puts a non-AEAD or "
            "non-forward-secret suite ahead of stronger ones, so most clients get it.",
            server_led + client_led,
            "Remove the weaker suites, so that only ECDHE suites with AES-GCM or "
            "ChaCha20-Poly1305 remain (Mozilla Intermediate). If they must stay, reorder "
            "the list so those come first.",
        )
    if client_led:
        return Finding(
            "server-order", Severity.COULD,
            "Server lets the client pick a weaker cipher than it could use",
            "The server follows the client's order, so a client that lists weak suites "
            "first gets one even though a strong suite was available.",
            client_led,
            "Remove the weaker suites. Once every suite left is strong, the order no "
            "longer matters, and Mozilla recommends letting the client choose. If they "
            "must stay, make the server enforce its own order.",
        )
    if tested:
        return Finding("server-order", Severity.OK,
                       "Server picks a strong cipher even when the client prefers weak ones")
    return None


def rule_dh_params(r: ScanResult) -> Finding | None:
    if r.dh_bits is None:
        return None
    if r.dh_bits < 2048:
        return Finding(
            "dh-params", Severity.MUST, f"Weak DH parameters ({r.dh_bits} bits)",
            "The Logjam research found 1024-bit DH groups within reach of nation-state "
            "attackers (https://weakdh.org/); Mozilla requires at least 2048 bits.",
            [f"DHE prime: {r.dh_bits} bits"],
            "Drop DHE suites in favour of ECDHE (Mozilla Intermediate has none). If DHE "
            "must stay, use the RFC 7919 ffdhe2048 group rather than generated parameters.",
        )
    return Finding("dh-params", Severity.OK, f"DH parameters are {r.dh_bits} bits")


_MOZILLA_REASONS = {
    "DHE": "DHE key exchange: Mozilla dropped it in guideline 5.8 because it costs the "
           "server far more CPU than ECDHE and invites resource-exhaustion attacks "
           "(D(HE)at, CVE-2002-20001)",
    "CCM_8": "AES-CCM_8 uses an 8-byte authentication tag; Mozilla allows AES-CCM only "
             "with the full 16-byte tag",
    "CCM": "Mozilla allows AES-CCM only for low-power embedded systems",
    "rare": "Mozilla disables ARIA, Camellia and SEED for low client support",
    "draft": "the ChaCha20 suites ending in _OLD use pre-standard codepoints, not the "
             "ones RFC 7905 assigns",
    "curve": "the elliptic curves listed are not weak, only outside the profile, whose "
             "groups are X25519MLKEM768, x25519, secp256r1 and secp384r1",
}


def _mozilla_reason(c: Cipher) -> str:
    if c.dhe:
        return "DHE"
    if c.name.endswith("_OLD"):
        return "draft"
    if "CCM_8" in c.name:
        return "CCM_8"
    if "_CCM" in c.name:
        return "CCM"
    if any(x in c.name for x in ("ARIA", "CAMELLIA", "SEED")):
        return "rare"
    return ""


def rule_mozilla(r: ScanResult) -> Finding | None:
    """Strong-but-unneeded algorithms that Mozilla's Intermediate profile leaves out.

    Weak and insecure suites are reported by the rules above, so only suites that
    pass them (forward secret + AEAD) are listed here, plus TLS 1.3 groups outside
    MOZILLA_GROUPS. Post-quantum groups are left to rule_pqc.
    """
    has_ciphers = "ciphers" in r.sections
    if not has_ciphers and "groups" not in r.sections:
        return None
    extras: list[tuple[str, str]] = []  # (evidence, reason key)
    if has_ciphers:
        allowed = {TLS13: set(MOZILLA_TLS13), TLS12: set(MOZILLA_TLS12)}
        for v, c in _ciphers_where(r, lambda c: c.strength == Strength.STRONG):
            if c.code not in allowed.get(v, set()):
                key = _mozilla_reason(c)
                extras.append((f"{version_name(v)}: {c.name}", key))
    for code, ok in r.groups.items():
        g = GROUPS_BY_CODE[code]
        if ok and code not in MOZILLA_GROUPS and not g.pqc:
            extras.append((f"TLS 1.3 group: {g.name}", "DHE" if g.bits else "curve"))
    ref = f"Server Side TLS {MOZILLA_VERSION}"
    if extras:
        keys = [k for k in _MOZILLA_REASONS if any(k == e[1] for e in extras)]
        reasons = "; ".join(_MOZILLA_REASONS[k] for k in keys)
        detail = ("These pass the checks above, but Mozilla's Intermediate profile ("
                  + ref + ") leaves them out. " + reasons[:1].upper() + reasons[1:] + ".")
        return Finding(
            "mozilla-intermediate", Severity.COULD,
            f"{len(extras)} cipher suite(s) or group(s) outside Mozilla Intermediate",
            detail,
            [e for e, _ in extras],
            "Limit TLS 1.2 to the six ECDHE suites with AES-GCM or ChaCha20-Poly1305, "
            "TLS 1.3 to TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 and "
            "TLS_CHACHA20_POLY1305_SHA256, and key exchange groups to X25519MLKEM768, "
            "x25519, secp256r1 and secp384r1.",
        )
    if not has_ciphers:
        return None
    tls12, tls13 = r.ciphers.get(TLS12, []), r.ciphers.get(TLS13, [])
    if not all(c.code in MOZILLA_TLS12 for c in tls12) or \
            not all(c.code in MOZILLA_TLS13 for c in tls13):
        return None  # deviations are weak/insecure suites, reported above
    if any(r.protocols.get(v) for v in DEPRECATED_VERSIONS):
        return None
    if tls13 and not tls12:
        title = f"Cipher suites match Mozilla Modern ({MOZILLA_VERSION})"
    elif tls12 and tls13:
        title = f"Cipher suites match Mozilla Intermediate ({MOZILLA_VERSION})"
    else:
        return None  # TLS 1.2 only: the tls13 finding covers the gap
    detail = "" if "groups" in r.sections else "Key exchange groups were not checked."
    return Finding("mozilla-intermediate", Severity.OK, title, detail)


def rule_pqc(r: ScanResult) -> Finding | None:
    if "groups" not in r.sections:
        return None
    if not r.tls13:
        return Finding(
            "pqc", Severity.COULD, "No post-quantum key exchange (TLS 1.3 is off)",
            "Hybrid ML-KEM key exchange needs TLS 1.3. Without it, recorded traffic "
            "could be decrypted later by a quantum computer (harvest now, decrypt later).",
            fix="Enable TLS 1.3, then the X25519MLKEM768 key exchange group.",
        )
    pqc = [GROUPS_BY_CODE[g] for g, ok in r.groups.items()
           if ok and GROUPS_BY_CODE[g].pqc]
    current = [g for g in pqc if not g.obsolete]
    obsolete = [g for g in pqc if g.obsolete]
    if current:
        f = Finding("pqc", Severity.OK,
                    "Post-quantum key exchange supported: "
                    + ", ".join(g.name for g in current),
                    evidence=[g.name for g in pqc])
        if obsolete:
            f.detail = ("The pre-standard Kyber draft group is still enabled too; it "
                        "is harmless but can be removed.")
        return f
    if obsolete:
        return Finding(
            "pqc", Severity.COULD,
            "Only the obsolete Kyber draft group is offered",
            "X25519Kyber768Draft00 (0x6399) predates the final ML-KEM standard (FIPS "
            "203). Clients that offer only X25519MLKEM768 get no PQC protection, e.g. Go "
            "1.24 and later, which removed the draft (https://go.dev/doc/go1.24).",
            [g.name for g in obsolete],
            "Upgrade the TLS stack and enable X25519MLKEM768 (0x11EC).",
        )
    return Finding(
        "pqc", Severity.COULD, "No post-quantum key exchange",
        "Traffic recorded today could be decrypted once large quantum computers exist "
        "(harvest now, decrypt later). Cloudflare reports that recent versions of all "
        "major browsers offer X25519MLKEM768 by default (https://blog.cloudflare.com/pq-2025/).",
        fix="Enable the X25519MLKEM768 group. It is on by default in OpenSSL 3.5+, "
            "Go 1.24+ and JDK 27 / 25.0.5+.",
    )


# --- Certificate ------------------------------------------------------------------

_REISSUE = ("Get a new certificate from the CA (or your internal CA) and install it with "
            "its intermediate certificates. ")


def _cert(r: ScanResult) -> CertInfo | None:
    if "certs" not in r.sections or r.cert is None:
        return None
    return r.cert.info


def _date(d: datetime) -> str:
    return f"{d:%Y-%m-%d %H:%M} UTC"


def _cert_names(c: CertInfo, limit: int = 20) -> list[str]:
    names = [f"subjectAltName: {n}" for n in c.san_dns + c.san_ip]
    if len(names) > limit:
        names = names[:limit] + [f"… and {len(names) - limit} more subjectAltName entries"]
    if c.subject_cn:
        names.append(f"Common Name: {c.subject_cn}")
    return names or ["the certificate names no host"]


# OpenSSL verify codes (X509_V_ERR_*) with a plainer title.
_UNTRUSTED = {
    9: "A CA certificate in the chain is not valid yet",
    10: "A CA certificate in the chain has expired",
    18: "Certificate is self-signed",
    19: "Certificate chain ends in an untrusted self-signed root",
    2: "Certificate chain is incomplete: an intermediate certificate is missing",
    20: "Certificate is not trusted: unknown issuer or missing intermediate certificate",
    21: "Certificate is not trusted: unknown issuer or missing intermediate certificate",
}


def rule_cert_trust(r: ScanResult) -> Finding | None:
    c = _cert(r)
    if c is None or r.cert.trusted is None:
        return None  # see unknowns()
    store = r.cert.trust_store
    if r.cert.trusted:
        detail = (f"Verified against the {store}." if store == "system CA store"
                  else f"Verified against the CA file {store}.")
        if r.cert.verify_code is None:
            return Finding("cert-trust", Severity.OK, "Certificate chain is trusted", detail)
        # "Expired" or "not yet valid" while the server's own certificate is out of its
        # dates: see scanner.trust_from_verify_error.
        return Finding(
            "cert-trust", Severity.OK,
            "Certificate chain is trusted (validity dates are checked separately)",
            detail + " OpenSSL stops at the first date error, so while the server's own "
            "certificate is out of its dates, the dates of its CA certificates are not "
            "checked: rescan once it is replaced.")
    code = r.cert.verify_code
    evidence = [f"OpenSSL verify error {code}: {r.cert.verify_message}",
                f"Subject: {c.subject}", f"Issuer: {c.issuer}"]
    if c.self_issued and c.subject_org.upper() == "WSO2" and c.subject_cn == "localhost":
        evidence.append("This looks like the default certificate of WSO2's wso2carbon "
                        "keystore (wso2carbon.jks or .p12): its private key ships with every "
                        "download of the product.")
    detail = ("Clients that verify certificates (browsers, curl, most API clients) refuse "
              "the connection. Clients told to skip verification to work around it cannot "
              "tell this server from a man in the middle.")
    if code in (9, 10):
        detail += (" The server's own certificate is within its dates, so the failing "
                   "certificate is an intermediate or the root. Usually the server sends an "
                   "outdated intermediate: replace it with the one your CA issues now.")
    if code in (2, 20, 21):
        detail += (f" Either the issuing CA is not in the {store}, or the server does not "
                   "send its intermediate certificates. For an internal CA, rescan with "
                   "--cafile pointing to that CA's certificate.")
    return Finding(
        "cert-trust", Severity.MUST,
        _UNTRUSTED.get(code, f"Certificate chain does not verify ({r.cert.verify_message})"),
        detail, evidence,
        "Install a certificate issued by a CA your clients trust (a public CA, or an "
        "internal CA distributed to every client). Configure the server to send the full "
        "chain: its certificate followed by the intermediate certificates.",
    )


def rule_cert_hostname(r: ScanResult) -> Finding | None:
    c = _cert(r)
    if c is None:
        return None
    name = r.sni or r.host
    match = matches_hostname(name, c)
    if match == "san":
        return Finding("cert-hostname", Severity.OK, f"Certificate is valid for {name}")
    fix = ("Get a certificate whose subjectAltName lists every name clients use to reach "
           "this server. A wildcard such as *.example.com covers exactly one label.")
    if match == "cn-only":
        return Finding(
            "cert-hostname", Severity.MUST,
            f"{name} is only in the certificate's Common Name, not in subjectAltName",
            "Host names belong in subjectAltName: RFC 9525 (section 2), which replaced RFC "
            "6125, says the Common Name MUST NOT be used to identify a service, and the "
            "CA/Browser Forum Baseline Requirements put names in subjectAltName. Browsers "
            "(Chrome since version 58) and Python's ssl module "
            "ignore the Common Name, so they reject this certificate.",
            _cert_names(c), fix,
        )
    return Finding(
        "cert-hostname", Severity.MUST, f"Certificate is not valid for {name}",
        "Clients that check host names (every browser and most HTTP libraries) refuse the "
        "connection. If clients reach the server under another name, rescan with that name "
        "(--sni NAME).",
        _cert_names(c), fix,
    )


def expiry_warn_days(c: CertInfo) -> float:
    """When the expiry countdown (orange) starts: CERT_EXPIRY_WARN_DAYS before
    notAfter, or a third of the lifespan if that is shorter. A 6-day certificate,
    renewed every few days, would otherwise be orange for its whole life."""
    return min(CERT_EXPIRY_WARN_DAYS, c.lifespan_days / 3)


def _days(x: float) -> str:
    return f"{x:.1f}".removesuffix(".0")


def rule_cert_expiry(r: ScanResult) -> Finding | None:
    c = _cert(r)
    if c is None:
        return None
    now = r.started
    fix = _REISSUE + ("Automate renewal, for example with ACME (RFC 8555), so that "
                      "expiry never depends on a person.")
    evidence = [f"Valid from {_date(c.not_before)} to {_date(c.not_after)}"]
    if now < c.not_before:
        return Finding(
            "cert-expiry", Severity.MUST,
            f"Certificate is not valid yet (valid from {_date(c.not_before)})",
            "Clients refuse a certificate before its notBefore date. Check the server "
            "clock and the certificate the server loads.", evidence, fix,
        )
    if now > c.not_after:
        ago = (now - c.not_after).days
        return Finding(
            "cert-expiry", Severity.MUST,
            f"Certificate expired on {_date(c.not_after)} "
            f"({ago} day{'s' if ago != 1 else ''} ago)",
            "Clients refuse an expired certificate.", evidence, fix,
        )
    days_left = c.days_left(now)
    warn_days = expiry_warn_days(c)
    if days_left <= warn_days:
        when = "within a day" if days_left <= 1 else f"in {days_left} days"
        if warn_days < CERT_EXPIRY_WARN_DAYS:
            start = (f"{_days(warn_days)} days before expiry: a third of this certificate's "
                     f"{_days(c.lifespan_days)}-day lifespan, as it is short-lived")
        else:
            start = f"{CERT_EXPIRY_WARN_DAYS} days before expiry"
        return Finding(
            "cert-expiry", Severity.COULD,
            f"Certificate expires {when} ({_date(c.not_after)})",
            f"tlsscan starts this countdown {start}. Once the certificate expires, "
            "clients refuse the connection.",
            evidence, "Renew the certificate before it expires. " + fix,
        )
    return Finding("cert-expiry", Severity.OK,
                   f"Certificate valid until {_date(c.not_after)} ({days_left} days left)")


def rule_cert_lifespan(r: ScanResult) -> Finding | None:
    c = _cert(r)
    if c is None:
        return None
    days = round(c.lifespan_days)
    if c.lifespan_days > MOZILLA_MAX_CERT_LIFESPAN:
        return Finding(
            "cert-lifespan", Severity.COULD,
            f"Certificate lifespan is {days} days (Mozilla Intermediate allows at most "
            f"{MOZILLA_MAX_CERT_LIFESPAN})",
            f"Mozilla's Intermediate profile ({MOZILLA_URL}) allows certificates of up to "
            f"{MOZILLA_MAX_CERT_LIFESPAN} days and recommends "
            f"{MOZILLA_RECOMMENDED_CERT_LIFESPAN}, to encourage automated issuance. A "
            "long-lived certificate is renewed so rarely that the procedure is forgotten, "
            "and a stolen key stays usable for longer.",
            [f"Valid from {_date(c.not_before)} to {_date(c.not_after)}"],
            f"Issue certificates for {MOZILLA_RECOMMENDED_CERT_LIFESPAN} days (at most "
            f"{MOZILLA_MAX_CERT_LIFESPAN}) and automate renewal, for example with ACME "
            "(RFC 8555).",
        )
    detail = ""
    if c.lifespan_days > MOZILLA_RECOMMENDED_CERT_LIFESPAN:
        detail = (f"Within Mozilla's {MOZILLA_MAX_CERT_LIFESPAN}-day maximum. Mozilla "
                  f"recommends {MOZILLA_RECOMMENDED_CERT_LIFESPAN} days with automated renewal.")
    return Finding("cert-lifespan", Severity.OK, f"Certificate lifespan is {days} days", detail)


def broken_key(c: CertInfo) -> tuple[str, str, str] | None:
    """(kind, key, why) when the key of `c` is broken or too weak to rely on (red),
    else None: kind is Broken, Weak or Obsolete, key describes it. For the server's
    certificate and its intermediates alike."""
    label = c.key_label()
    e = c.key_exponent
    if c.key_type in ("RSA", "RSA-PSS") and (
            c.bad_huge_exponent or e is not None and (e < 3 or e % 2 == 0)):
        why = ("RFC 8017 (section 3.1) requires an RSA public exponent that is odd and at "
               "least 3.")
        if e == 1:
            why += (" With exponent 1, RSA does nothing: a valid signature is the padded "
                    "hash of the message itself, so anyone can forge one.")
        what = "an invalid public exponent of over 64 bits" if e is None else \
            f"public exponent {e}"
        return "Broken", f"{label} with {what}", why
    if c.key_type in ("RSA", "RSA-PSS") and (c.key_bits or 0) < MOZILLA_RSA_KEY_SIZE:
        return ("Weak", label,
                ("RSA keys under 2048 bits are within reach of well-funded attackers, and "
                 "NIST disallowed them for signatures after 2013 (SP 800-131A)."))
    if c.key_type == "EC" and c.key_bits and c.key_bits < MIN_EC_KEY_BITS:
        return ("Weak", label,
                (f"Elliptic-curve keys under {MIN_EC_KEY_BITS} bits give less than the "
                 "112-bit security that NIST requires (SP 800-131A), the level of RSA 2048."))
    if c.key_type == "DSA":
        return ("Obsolete", label,
                ("TLS 1.3 removed DSA (RFC 9846, section 1.3), and publicly trusted CAs no "
                 "longer issue DSA certificates."))
    return None


_BROKEN_HASH_WHY = ("MD5 and SHA-1 have practical collision attacks (for SHA-1: SHAttered, "
                    "https://shattered.io/), so a certificate with the same signature can be "
                    "forged. Browsers reject SHA-1 certificates.")


def broken_signature(c: CertInfo) -> bool:
    """The signature on `c` uses a hash with practical collisions (red)."""
    return c.sig_alg in BROKEN_SIGNATURES


_INTERMEDIATE_FIX = ("Install the intermediate certificate your CA issues now in place of "
                     "this one: the server sends it after its own certificate, in the same "
                     "file or keystore entry. The server's key and certificate can stay. If "
                     "the CA issues only this intermediate, move to a CA that does not.")


_ANCHOR_FIX = ("Replace the trust anchor (the root, or the CA certificate given to --cafile) "
               "with one whose key is ECDSA P-256 or P-384, or RSA "
               f"{MOZILLA_RSA_KEY_SIZE} bits or more, reissue the certificates below it, and "
               "have clients trust the new one. A public CA's root this weak should no "
               "longer be in any trust store: check the CA store the scan used.")

_INTERMEDIATE = "Intermediate certificate"
_ANCHOR = "Trust anchor"


def _ca_problems(r: ScanResult, test, anchor: bool) -> list[tuple[str, CertInfo, object]]:
    """(role, CA certificate, result of `test`) for each CA certificate of the chain
    that `test` flags: the intermediates, and with `anchor` the trust anchor."""
    cas = [(_INTERMEDIATE, i) for i in r.cert.intermediates]
    if anchor and r.cert.trust_anchor is not None:
        cas.append((_ANCHOR, r.cert.trust_anchor))
    return [(role, i, res) for role, i in cas if (res := test(i))]


def _ca_evidence(role: str, i: CertInfo, what: str) -> list[str]:
    return [f"{role}: {i.subject}", what, f"Issued by: {i.issuer}"]


def _ca_fix(problems: list[tuple[str, CertInfo, object]]) -> str:
    roles = {role for role, _, _ in problems}
    return " ".join(fix for role, fix in ((_INTERMEDIATE, _INTERMEDIATE_FIX),
                                          (_ANCHOR, _ANCHOR_FIX)) if role in roles)


def _chain_caveat(r: ScanResult, f: Finding | None) -> Finding | None:
    """A green or orange cert-key / cert-signature finding judged the server's own
    certificate only when the intermediates went unchecked: say so. A red one
    stands whatever the intermediates hold."""
    if f is not None and f.severity != Severity.MUST and not r.cert.intermediates_checked:
        f.detail = (f.detail + " " if f.detail else "") + (
            "This covers the server's certificate only: the intermediate certificates "
            "were not checked, nor the trust anchor's key (see the certificate's chain "
            "notes).")
    return f


# Findings whose scope grew without a new id (see judged_with_less).
RESCOPED_FINDING_IDS = frozenset({"cert-key", "cert-signature", "mozilla-intermediate"})


def judged_with_less(r: ScanResult, fid: str, *, intermediates: bool = True,
                     trust_anchor: bool = True, newer_scope: bool = True,
                     sections: set[str] | None = None) -> Finding | None:
    """`fid` (one of RESCOPED_FINDING_IDS) as a scan that saw less would have judged
    it: without the intermediate certificates, without the trust anchor, or, with
    newer_scope False, as tlsscan judged it before the report had a `checks` list
    (no RSA exponent check, no elliptic curve groups outside the profile). `sections`,
    if given, are those the other scan ran (for mozilla-intermediate). --compare
    uses it to tell what a baseline could not have seen from a real change."""
    if fid == "mozilla-intermediate":
        if sections is not None:
            r = replace(r, sections=r.sections & sections,
                        groups=r.groups if "groups" in sections else {})
        if not newer_scope:
            r = replace(r, groups={code: ok for code, ok in r.groups.items()
                                   if not _curve_outside_profile(code)})
        return rule_mozilla(r)
    rule = {"cert-key": _cert_key, "cert-signature": _cert_signature}[fid]
    if r.cert is None or r.cert.info is None:
        return None
    cert = replace(r.cert, intermediates=r.cert.intermediates if intermediates else [],
                   trust_anchor=r.cert.trust_anchor if trust_anchor else None)
    if not newer_scope:
        cert = replace(cert, info=replace(cert.info, key_exponent=None,
                                               bad_huge_exponent=False))
    return rule(replace(r, cert=cert))


def _curve_outside_profile(code: int) -> bool:
    """An elliptic curve group (not DHE, not post-quantum) outside MOZILLA_GROUPS."""
    g = GROUPS_BY_CODE[code]
    return code not in MOZILLA_GROUPS and not g.pqc and not g.bits


def rule_cert_key(r: ScanResult) -> Finding | None:
    return _chain_caveat(r, _cert_key(r))


def _cert_key(r: ScanResult) -> Finding | None:
    c = _cert(r)
    if c is None:
        return None
    label = c.key_label()
    ref = f"Mozilla Intermediate ({MOZILLA_VERSION}) allows ECDSA keys on P-256 or P-384 " \
          f"and RSA keys of at least {MOZILLA_RSA_KEY_SIZE} bits, and recommends ECDSA P-256."
    fix = _REISSUE + ("Generate the new key as ECDSA P-256 (recommended) or RSA "
                      f"{MOZILLA_RSA_KEY_SIZE} bits or more.")
    weak_cas = _ca_problems(r, broken_key, anchor=True)
    ca_evidence = [line for role, i, (_, key, _) in weak_cas
                   for line in _ca_evidence(role, i, f"Key: {key}")]
    broken = broken_key(c)
    if broken is not None:
        kind, key, why = broken
        return Finding("cert-key", Severity.MUST, f"{kind} certificate key: {key}",
                       ref + " " + why, [f"Subject: {c.subject}", f"Key: {label}"] + ca_evidence,
                       fix + (" " + _ca_fix(weak_cas) if weak_cas else ""))
    if weak_cas:
        role, _, (kind, key, why) = weak_cas[0]
        more = f" (and {len(weak_cas) - 1} more)" if len(weak_cas) > 1 else ""
        where = "an intermediate certificate" if role == _INTERMEDIATE else "the trust anchor"
        return Finding(
            "cert-key", Severity.MUST, f"{kind} key in {where}: {key}{more}",
            why + " A client that trusts the chain relies on the key of every certificate "
            "in it, the trust anchor's included: whoever recovers one of these keys can "
            "issue a certificate for any server that the client accepts.",
            ca_evidence, _ca_fix(weak_cas))
    if c.key_type == "RSA" and c.key_bits and c.key_bits >= MOZILLA_RSA_KEY_SIZE:
        return Finding("cert-key", Severity.OK, f"Certificate key: {label}",
                       "Allowed by Mozilla Intermediate. Mozilla recommends ECDSA P-256 keys, "
                       "which make smaller certificates and faster handshakes.")
    if c.key_type == "EC" and c.curve in MOZILLA_CERT_CURVES:
        return Finding("cert-key", Severity.OK, f"Certificate key: {label}")
    if c.key_type in ("Ed25519", "Ed448"):
        why = (" Mozilla leaves EdDSA certificates out because client support is still "
               "limited: web browsers do not accept them.")
    elif c.key_type == "EC" and c.curve == "explicit parameters":
        why = (" This key spells out its curve's parameters instead of naming the curve. "
               "RFC 5480 (section 2.1.1) says the specified and implicit curve forms MUST "
               "NOT be used in certificates. The CA/Browser Forum Baseline Requirements "
               "(section 7.1.3.1.2) and Mozilla's Root Store Policy (section 5.1.2) require "
               "the named-curve encoding, so no publicly trusted CA may issue this key.")
    elif c.key_type == "EC":
        why = " Clients support other curves less widely."
    else:
        why = " Many clients do not support this key type."
    return Finding(
        "cert-key", Severity.COULD, f"Certificate key {label} is outside Mozilla Intermediate",
        ref + why, [f"Subject: {c.subject}", f"Key: {label}"], fix,
    )


def rule_cert_signature(r: ScanResult) -> Finding | None:
    return _chain_caveat(r, _cert_signature(r))


def _cert_signature(r: ScanResult) -> Finding | None:
    c = _cert(r)
    if c is None:
        return None
    fix = _REISSUE + "Ask for a signature with SHA-256 (RSA) or ECDSA with SHA-256 or SHA-384."
    # A dotted OID, alone or as the hash of RSASSA-PSS: not in constants.SIGNATURE_OIDS
    # or HASH_OIDS, so tlsscan cannot tell whether it is broken.
    unknown = c.sig_alg.rsplit(" ", 1)[-1][:1].isdigit()
    weak_cas = _ca_problems(r, broken_signature, anchor=False)  # nothing checks its signature
    ca_evidence = [line for role, i, _ in weak_cas
                   for line in _ca_evidence(role, i, f"Signature algorithm: {i.sig_alg}")]
    if broken_signature(c):
        return Finding(
            "cert-signature", Severity.MUST,
            f"Certificate signed with a broken hash: {c.sig_alg}", _BROKEN_HASH_WHY,
            [f"Signature algorithm: {c.sig_alg}", f"Issuer: {c.issuer}"] + ca_evidence,
            fix + (" " + _INTERMEDIATE_FIX if weak_cas else ""),
        )
    if weak_cas:
        more = f" (and {len(weak_cas) - 1} more)" if len(weak_cas) > 1 else ""
        return Finding(
            "cert-signature", Severity.MUST,
            f"Intermediate certificate signed with a broken hash: {weak_cas[0][1].sig_alg}{more}",
            _BROKEN_HASH_WHY + " A client that trusts the chain relies on every signature "
            "in it except the root's, so a forged intermediate can vouch for any server.",
            ca_evidence, _INTERMEDIATE_FIX,
        )
    if c.sig_alg in MOZILLA_CERT_SIGNATURES:
        return Finding("cert-signature", Severity.OK, f"Certificate signature: {c.sig_alg}")
    if unknown:
        title = f"Certificate signature algorithm {c.sig_alg} is not recognised"
        why = ("tlsscan does not know this algorithm, so it cannot say whether it is broken. "
               "Clients that do not know it either refuse the certificate.")
    else:
        title = f"Certificate signature {c.sig_alg} is outside Mozilla Intermediate"
        why = "This algorithm is not broken, but not every client supports it."
    return Finding(
        "cert-signature", Severity.COULD, title,
        f"Mozilla Intermediate ({MOZILLA_VERSION}) lists sha256WithRSAEncryption and "
        "ecdsa-with-SHA256, SHA384 and SHA512. " + why,
        [f"Signature algorithm: {c.sig_alg}", f"Issuer: {c.issuer}"], fix,
    )


# Version-like tokens: "nginx/1.25.3", "Jetty(9.4.8.v20171121)", "Microsoft-IIS/10.0", "PHP/8".
_VERSION_RE = re.compile(r"\d+\.\d+|/\s*v?\d|\bv\d+\b")
# Server software tlsscan recognises in a Server header. Any X-Powered-By or
# X-AspNet* header names the technology by definition.
_PRODUCTS = (
    "apache", "httpd", "nginx", "openresty", "tengine", r"microsoft-iis", "iis",
    r"microsoft-httpapi", "tomcat", "coyote", "jetty", "wso2", "carbon", "synapse",
    "passthrough", "ballerina", "undertow", "wildfly", "jboss", "weblogic", "websphere",
    "liberty", "glassfish", "payara", "envoy", "istio", "haproxy", "traefik", "caddy",
    "lighttpd", "litespeed", "openlitespeed", "gunicorn", "uvicorn", "hypercorn",
    "werkzeug", "waitress", "tornado", "cherrypy", "twisted", "kestrel", "express",
    r"node\.js", "node", "php", "python", "ruby", "puma", "unicorn", "passenger",
    "phusion", "cowboy", "netty", r"vert\.x", "quarkus", "micronaut", "helidon",
    "grizzly", "spring", "nexus", "sonatype", "jenkins", "artifactory", "jfrog",
    "gitlab", "keycloak", "kong", "tyk", "mulesoft", "oracle", "varnish", "squid",
    "openssl", "mod_ssl", "ubuntu", "debian", "centos", r"red hat", "win32", "win64",
)
_PRODUCT_RE = re.compile(r"\b(?:" + "|".join(_PRODUCTS) + r")\b", re.IGNORECASE)


# Gateway errors: a proxy or load balancer answered because the application did
# not (RFC 9110, sections 15.6.3 to 15.6.5).
GATEWAY_ERRORS = {502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout"}


@dataclass
class Unknown:
    """A check that ran but could not reach a verdict. Not counted in the verdict."""
    id: str
    title: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


def unknowns(r: ScanResult) -> list[Unknown]:
    out: list[Unknown] = []
    if _legacy_hello_checked(r):
        version = version_name(_highest_legacy(r))
        if r.secure_renegotiation is None:
            out.append(Unknown(
                "renegotiation", "Secure renegotiation: unknown",
                f"The server accepted {version} earlier, but not the {version} hello sent "
                "to check secure renegotiation and compression. Rescan."))
        if r.secure_renegotiation is None and r.compression is None:
            # Listed under its own id: --compare must not take it for checked.
            out.append(Unknown(
                "compression", "TLS compression: unknown",
                f"The {version} hello that checks it was not answered. Rescan."))
        if r.secure_renegotiation is not None and r.compression is None:
            out.append(Unknown(
                "compression", "TLS compression: unknown",
                f"The server did not accept a {version} hello that offered compression "
                "methods, but accepted one that offered none, so tlsscan could not see "
                "whether it would compress. A dropped connection or a timeout can cause "
                "this: rescan. If it persists, the server refuses such hellos."))
        elif r.compression is not None and r.compression not in COMPRESSION_OFFERED:
            out.append(Unknown(
                "compression", "TLS compression: unknown",
                f"In answer to a {version} hello, the server chose compression method "
                f"{r.compression}, which tlsscan did not offer. The TLS 1.2 specification "
                "(RFC 5246, section 7.4.1.3) lets a server choose only a method the client "
                "offered, so clients abort such a handshake, and tlsscan cannot tell "
                "whether the server would compress with a method it was offered."))
    h = r.http
    if h is not None and h.error and rule_server_header(r) is None:
        advice = (" The missing part may hold the headers checked here. Rescan; if this "
                  "persists, the server or a proxy in front of it cuts its responses short."
                  if h.cut_off else
                  " If this port does not carry HTTP, scan it with the scheme of its protocol "
                  "(e.g. ldaps://, smtps://, or tls:// for others): the header check then "
                  "does not run.")
        out.append(Unknown("server-header", "Server header: not checked",
                           f"{h.error}.{advice}"))
    elif h is not None and not h.error and h.code in GATEWAY_ERRORS:
        gateway = (f"GET / returned HTTP {h.code}, a gateway error: a proxy or load balancer "
                   "answered because the application did not, so the application's own "
                   "headers were not seen. Rescan when the application is up.")
        if rule_server_header(r) is None:
            out.append(Unknown(
                "server-header",
                f"Server header: unknown (HTTP {h.code} {GATEWAY_ERRORS[h.code]})", gateway))
        if rule_hsts(r) is None and not _checked_name_is_ip(r):
            out.append(Unknown("hsts", f"HSTS: unknown (HTTP {h.code} {GATEWAY_ERRORS[h.code]})",
                               gateway))
    if h is not None and h.error and rule_hsts(r) is None and not _checked_name_is_ip(r):
        out.append(Unknown("hsts", "HSTS: not checked", f"{h.error}."))
    c = r.cert if "certs" in r.sections else None
    if c is not None and c.info is None:
        out.append(Unknown("certificate", "Certificate: not checked",
                           f"{c.error}. None of the certificate checks ran."))
    elif c is not None and c.trusted is None and c.client_cert_required:
        out.append(Unknown(
            "cert-trust", "Certificate chain: not verified (client certificate required)",
            f"{c.trust_error}. The other certificate checks used the certificate the server "
            "sent before it asked for one."))
    elif c is not None and c.trusted is None:
        advice = (" Rescan with --cafile pointing to the CA bundle your clients use, or set "
                  "SSL_CERT_FILE to a CA bundle." if c.store_problem else
                  " Rescan; if this persists, scan each server behind the address directly.")
        out.append(Unknown("cert-trust", "Certificate chain: trust not determined",
                           f"{c.trust_error}.{advice}"))
    out.extend(_prod_unknowns(r))
    return out


def rule_server_header(r: ScanResult) -> Finding | None:
    if r.http is None or (r.http.error and not r.http.cut_off):
        return None
    gateway = r.http.code in GATEWAY_ERRORS
    versioned, named, generic = [], [], []
    for name, value in r.http.headers:
        line = f"{name}: {value}"
        if _VERSION_RE.search(value):
            versioned.append(line)
        elif name.lower() != "server" or _PRODUCT_RE.search(value):
            named.append(line)
        else:
            generic.append(line)
    if (gateway or r.http.cut_off) and not (versioned or named):
        return None  # no verdict: see unknowns()
    seen_on = (f" Seen on an HTTP {r.http.code} response, so these headers come from "
               "whatever answered in front of the application." if gateway else "")
    fix = ("Send a generic Server value, or none, and remove X-Powered-By and "
           "X-AspNet-Version / X-AspNetMvc-Version headers.")
    if versioned:
        return Finding(
            "server-header", Severity.MUST,
            "Response headers reveal the server software version",
            "A version number lets an attacker look for vulnerabilities specific to that "
            "release (https://pentest-tools.com/blog/essential-http-security-headers)."
            + seen_on,
            versioned + named, fix,
        )
    if named:
        return Finding(
            "server-header", Severity.COULD,
            "Response headers reveal the server software",
            "The header names the server software. Pentest guidance is to mask it by "
            "reconfiguring the server "
            "(https://pentest-tools.com/blog/essential-http-security-headers)." + seen_on,
            named, fix,
        )
    if generic:
        return Finding(
            "server-header", Severity.OK,
            "Server header reveals no product or version",
            "tlsscan does not recognise this value as a product name. Check that it does "
            "not identify your stack.",
            generic,
        )
    return Finding("server-header", Severity.OK,
                   "No Server or X-Powered-By header in the response")


def _checked_name_is_ip(r: ScanResult) -> bool:
    try:
        ipaddress.ip_address((r.sni or r.host).strip("[]"))
        return True
    except ValueError:
        return False


def _age(seconds: int) -> str:
    if seconds < 86400:
        return f"{seconds} second{'s' if seconds != 1 else ''}"
    return f"{seconds} seconds ({_days(seconds / 86400)} days)"


def rule_hsts(r: ScanResult) -> Finding | None:
    h = r.http
    # Browsers never note an IP address as an HSTS host (RFC 6797, section 8.1.1).
    if h is None or (h.error and not h.cut_off) or _checked_name_is_ip(r):
        return None
    policy = h.hsts_policy
    if policy is None and h.cut_off:
        return None  # the lost part may have held it: see unknowns()
    if policy is None and h.code in GATEWAY_ERRORS:
        return None  # no verdict: see unknowns()
    evidence = ([f"Strict-Transport-Security: {h.hsts}"] if h.hsts is not None else
                [f"No Strict-Transport-Security header in the response to GET / ({h.status})"])
    fix = (f"Send `Strict-Transport-Security: max-age={MOZILLA_HSTS_MIN_AGE}` (Mozilla's "
           f"value; at least {HSTS_MIN_AGE}, 180 days) on every HTTPS response. Browsers then "
           "use only HTTPS for this host for max-age seconds, and no longer let users click "
           "through certificate errors: make sure the certificate is trusted and every page "
           "works over HTTPS first. Start with a short max-age such as 300 and raise it once "
           "nothing breaks. Leave out includeSubDomains and preload unless every subdomain "
           "serves HTTPS with a trusted certificate: browsers remember them too, and leaving "
           "a preload list takes months.")
    why = ("Without HSTS (RFC 6797), a browser sent to http:// (a typed address, an old "
           "link) first connects without encryption, where an attacker on the network can "
           "keep it on HTTP (SSL stripping).")
    if policy is None:
        detail = why
        if h.code is not None and h.code >= 400:
            detail += (f" The response was HTTP {h.code}: some servers add the header only to "
                       "successful responses (nginx's add_header without `always`), so check "
                       "that a page answering 200 sends it.")
        return Finding("hsts", Severity.COULD, "No HSTS header (Strict-Transport-Security)",
                       detail, evidence, fix)
    if not policy.valid:
        return Finding(
            "hsts", Severity.COULD, "HSTS header is invalid, so browsers ignore it",
            f"{policy.problem[:1].upper()}{policy.problem[1:]}. RFC 6797 (section 6.1) tells "
            "browsers to ignore an HSTS header that does not follow its syntax. " + why,
            evidence, fix)
    if policy.max_age == 0:
        return Finding(
            "hsts", Severity.COULD, "HSTS is switched off (max-age=0)",
            "max-age=0 tells browsers to forget this host's HSTS policy (RFC 6797, section "
            "6.1.1). " + why, evidence, fix)
    if policy.max_age < HSTS_MIN_AGE:
        return Finding(
            "hsts", Severity.COULD, f"HSTS max-age is short: {_age(policy.max_age)}",
            f"tlsscan asks for at least {HSTS_MIN_AGE // 86400} days, and Mozilla's profile "
            f"({MOZILLA_URL}) for {MOZILLA_HSTS_MIN_AGE} seconds (2 years). A browser that "
            "has not visited for longer than max-age is unprotected again on its next "
            "visit.", evidence, fix)
    detail = ""
    if policy.max_age < MOZILLA_HSTS_MIN_AGE:
        detail = (f"Mozilla's profile ({MOZILLA_URL}) asks for at least "
                  f"{MOZILLA_HSTS_MIN_AGE} seconds (2 years).")
    return Finding("hsts", Severity.OK, f"HSTS enabled: max-age {_age(policy.max_age)}",
                   detail, evidence)


# --- Production setup (vendor production security guidelines) -----------------
#
# Two sources feed these rules: the network probes of the prod-setup test
# (r.prod, "prodsetup" section) and the review of a copied deployment.toml
# (r.config, "config" section). A finding both can see merges their evidence; it is
# as severe as the worst of them.

_CONFIG_SEVERITY = {"red": Severity.MUST, "orange": Severity.COULD}
_GUIDELINE = "The vendor's production security guidelines ask for this."

Measured = list[tuple[Severity, str]]


def _prod(r: ScanResult):
    return r.prod if "prodsetup" in r.sections else None


def _config(r: ScanResult):
    c = r.config if "config" in r.sections else None
    return c if c is not None and c.error is None else None


def _port_label(port: int, default_port: int, name: str, offset: int) -> str:
    base = f" = {default_port} + offset {offset}" if offset else ""
    return f"port {port} ({name}{base})"


def _prod_finding(r: ScanResult, fid: str, measured: Measured | None, bad: str, good: str,
                  detail: str, fix: str, not_applicable: str = "") -> Finding | None:
    """The finding for `fid` from the network evidence (None: not measured) and the
    config review's issues. None when neither reached a verdict."""
    lines = list(measured or [])
    judged = measured is not None
    c = _config(r)
    if c is not None and fid in c.evaluated:
        judged = True
        lines += [(_CONFIG_SEVERITY[i.severity], f"deployment.toml: {i.where}: {i.what}")
                  for i in c.issues_for(fid)]
    if not judged:
        if c is not None and fid in c.not_applicable and not_applicable:
            return Finding(fid, Severity.OK, not_applicable)
        return None
    severity = max((s for s, _ in lines), default=Severity.OK)
    lines.sort(key=lambda x: -x[0])
    if severity == Severity.OK:
        return Finding(fid, Severity.OK, good, evidence=[t for _, t in lines])
    return Finding(fid, severity, bad, detail, [t for _, t in lines], fix)


def rule_prod_default_keystore(r: ScanResult) -> Finding | None:
    p = _prod(r)
    measured: Measured | None = None
    if p is not None:
        measured = [(Severity.MUST if c.default_match else Severity.OK,
                     f"{_port_label(c.port, c.default_port, c.name, p.offset)}: "
                     + (c.default_match or "not the certificate the product ships with"))
                    for c in p.certs if c.info is not None] or None
    return _prod_finding(
        r, "prod-default-keystore", measured,
        "The product's default keystore or its passwords are in use",
        "No default keystore in use",
        "The keystores the product ships with, and their passwords, are the same in every "
        "copy of the product: anyone can read their private keys, impersonate the server "
        "and forge what it signs. " + _GUIDELINE,
        "Create keystores with your own keys and passwords, and remove the default "
        "certificate from the truststore.")


def rule_prod_default_credentials(r: ScanResult) -> Finding | None:
    p = _prod(r)
    measured: Measured | None = None
    if p is not None and p.credentials is not None and p.credentials.accepted is not None:
        cr = p.credentials
        measured = [(Severity.MUST if cr.accepted else Severity.OK,
                     f"GET {cr.path} with the published default credentials (user "
                     f"{cr.username}): {cr.status}, "
                     + ("accepted" if cr.accepted else "refused"))]
    return _prod_finding(
        r, "prod-default-credentials", measured,
        "Default administrator credentials",
        "The default administrator credentials are not in use",
        "The product's default administrator credentials are published: with them, anyone "
        "who reaches the server administers it. " + _GUIDELINE,
        "Change the administrator's password, and keep it out of configuration files in "
        "plain text.")


def rule_prod_client_credentials(r: ScanResult) -> Finding | None:
    return _prod_finding(
        r, "prod-client-credentials", None,
        "The bundled web applications use their default credentials",
        "The bundled web applications' credentials were changed",
        "The web applications bundled with the product authenticate to its REST APIs with "
        "a published password. " + _GUIDELINE,
        "Set your own app_password and its SHA-256 hash.")


def rule_prod_plain_http(r: ScanResult) -> Finding | None:
    p = _prod(r)
    measured: Measured | None = None
    if p is not None and p.plain_http:
        measured = []
        for pp in p.plain_http:
            label = _port_label(pp.port, pp.default_port, pp.name, p.offset)
            if pp.open:
                what = (f"answers plain HTTP: {pp.http_status}" if pp.http_status else
                        "accepts connections (no HTTP answer to GET /)")
                measured.append((_CONFIG_SEVERITY.get(pp.severity, Severity.MUST),
                                 f"{label}: {what}"))
            else:
                measured.append((Severity.OK, f"{label}: {pp.detail}"))
    return _prod_finding(
        r, "prod-plain-http", measured,
        "Plain-HTTP transport enabled",
        "No plain-HTTP transport",
        "Over plain HTTP, passwords, session cookies and bearer tokens cross the network "
        "unencrypted; a redirect to HTTPS does not protect the first request. " + _GUIDELINE,
        "Disable the plain-HTTP transports; if one must stay for internal use, block its "
        "port at the firewall.")


def rule_prod_admin_exposed(r: ScanResult) -> Finding | None:
    p = _prod(r)
    if p is None or not p.outside or not p.admin_paths:
        return None  # only a scan from outside the DMZ tells (see unknowns)
    measured: Measured = []
    for a in p.admin_paths:
        if a.error is not None:
            measured.append((Severity.OK, f"GET {a.path}: no answer ({a.error})"))
        elif a.code in (403, 404):
            measured.append((Severity.OK, f"GET {a.path}: {a.status}, blocked"))
        else:
            measured.append((Severity.MUST, f"GET {a.path} ({a.name}): {a.status}"))
    return _prod_finding(
        r, "prod-admin-exposed", measured,
        "Admin interfaces reachable from outside the DMZ",
        "Admin interfaces blocked from outside the DMZ",
        "The management console, the SOAP admin services and the admin portals should be "
        "reachable only from the internal network: from outside, they expose the product "
        "to password guessing and to every flaw in them. Any answer other than 403 or 404 "
        "counts as reachable: an error page still shows the path is served. " + _GUIDELINE,
        "Block these paths at the load balancer, proxy or firewall in front of the "
        "product, preferably with an allowlist of the paths users need.")


def rule_prod_internal_ports(r: ScanResult) -> Finding | None:
    p = _prod(r)
    if p is None or not p.outside or not p.internal_ports:
        return None  # only a scan from outside the DMZ tells (see unknowns)
    measured: Measured = [
        (Severity.MUST if ip.open else Severity.OK,
         f"{_port_label(ip.port, ip.default_port, ip.name, p.offset)}: {ip.detail}")
        for ip in p.internal_ports]
    return _prod_finding(
        r, "prod-internal-ports", measured,
        "Internal ports accept connections from outside the DMZ",
        "No internal port reachable from outside the DMZ",
        "Clustering, JMX, message broker and similar ports carry unauthenticated or "
        "administrative traffic between the product's own nodes. A TCP connect cannot "
        "tell which program listens: an open port may belong to another program on the "
        "same host, which should not be reachable either. " + _GUIDELINE,
        "Allow these ports only between the product's nodes, at the host or network "
        "firewall.")


def rule_prod_frame_ancestors(r: ScanResult) -> Finding | None:
    p = _prod(r)
    if p is None:
        return None
    measured: Measured = []
    for path in p.portal_paths:
        if path.code is None or not 200 <= path.code < 300:
            continue  # not the page itself (see unknowns)
        where = f"GET {path.path}"
        if not path.frame_ancestors:
            if path.cut_off:
                continue  # the header may be in the part not received
            xfo = (f" (X-Frame-Options: {path.frame_options} is no substitute)"
                   if path.frame_options else "")
            measured.append((Severity.COULD,
                             f"{where}: no frame-ancestors in Content-Security-Policy{xfo}"))
        elif p.frame_ancestors_none_breaks and any("'none'" in s for s in path.frame_ancestors):
            measured.append((Severity.COULD, f"{where}: frame-ancestors 'none', which breaks "
                             "the product's own pages that frame these"))
        else:
            measured.append((Severity.OK,
                             f"{where}: frame-ancestors {' '.join(path.frame_ancestors[0])}"))
    return _prod_finding(
        r, "prod-frame-ancestors", measured or None,
        "Portals do not restrict who may frame them",
        "Portals restrict who may frame them",
        "Without a Content-Security-Policy frame-ancestors directive, another site can "
        "frame the portal and trick users into clicking in it (clickjacking). The "
        "guideline asks for the CSP header; X-Frame-Options, its older form, does not "
        "meet it. " + _GUIDELINE,
        "Send Content-Security-Policy: frame-ancestors 'self' on the portal pages, at the "
        "load balancer or with the product's header filter.")


def rule_prod_default_ports(r: ScanResult) -> Finding | None:
    p = _prod(r)
    measured: Measured | None = None
    if p is not None and p.offset_known:
        measured = [(Severity.COULD if p.offset == 0 else Severity.OK,
                     f"port offset {p.offset} (from {p.offset_from})")]
    return _prod_finding(
        r, "prod-default-ports", measured,
        "The product runs on its default ports",
        "The product runs on ports other than its defaults",
        "Default ports tell an attacker which product listens and make it easy to find. "
        + _GUIDELINE,
        "Set a port offset, and update the load balancer, firewall rules and client URLs.")


def _config_rule(r: ScanResult, fid: str, bad: str, good: str, detail: str, fix: str,
                 not_applicable: str = "") -> Finding | None:
    return _prod_finding(r, fid, None, bad, good, detail + " " + _GUIDELINE, fix,
                         not_applicable)


def rule_prod_plaintext_secrets(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-plaintext-secrets", "Secrets in plain text in the configuration",
        "No secret in plain text in the configuration",
        "Anyone who reads the file, or a backup or copy of it, gets these secrets.",
        "Encrypt them with Secure Vault (the cipher tool) and refer to them as "
        "$secret{alias}, or read them from the environment.")


def rule_prod_datastore(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-datastore", "Data stores not set up for production",
        "Data stores set up for production",
        "The embedded H2 database is for development and testing only; connections to "
        "databases and directories should use TLS and an account without administrative "
        "rights.",
        "Move to a production database, enable TLS in each connection URL, and connect "
        "with a least-privileged account.")


def rule_prod_userstore_read_only(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-userstore-read-only", "External user store connected read-write",
        "External user store connected read-only",
        "A product that only needs to read users should not be able to change the "
        "directory.",
        "Use the read-only user store type.",
        "No external LDAP or Active Directory user store: read-only access does not apply")


def rule_prod_encryption_key(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-encryption-key", "No encryption key of your own",
        "Encryption key of your own set",
        "Without a key of its own, the product encrypts stored secrets with a key it "
        "generates or ships with.",
        "Generate a 256-bit key, set it before the first start, use the same one on every "
        "node, and encrypt it with Secure Vault.")


def rule_prod_tryit(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-tryit", "Try-It tool enabled", "Try-It tool disabled",
        "The Try-It tool lets users make the server call external services.",
        "Disable it (tryItFunctionalityDisabled = true).")


def rule_prod_script_access(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-script-access", "Scripts can reach Java classes without an allow list",
        "Scripts reach only allowed Java classes",
        "Script mediators can call Java classes; without an allow list, a script can "
        "reach the runtime, files and processes.",
        "Restrict scripts with the allow list the guideline gives.")


def rule_prod_mediator_access(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-mediator-access", "API policies can use any mediator",
        "API policies use only allowed mediators",
        "Mediators in API policies run inside the gateway; some can call out or run code.",
        "Allow only the mediators API policies need, with the guideline's allow list.")


def rule_prod_wsdl_secret(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-wsdl-secret", "Weak WSDL URL generation secret",
        "WSDL URL generation secret set",
        "The secret protects the WSDL URLs the Developer Portal generates; the guideline "
        "recommends at least 32 random characters.",
        "Generate one with openssl rand -base64 32 and encrypt it with Secure Vault.")


def rule_prod_sensitive_query(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-sensitive-query", "Credentials accepted in query strings",
        "Credentials rejected in query strings",
        "Credentials in a URL's query string end up in access logs and proxies' logs.",
        "Reject username, password and client_secret as query parameters.")


PROD_RULES = [
    rule_prod_default_keystore,
    rule_prod_default_credentials,
    rule_prod_client_credentials,
    rule_prod_plain_http,
    rule_prod_admin_exposed,
    rule_prod_internal_ports,
    rule_prod_frame_ancestors,
    rule_prod_default_ports,
    rule_prod_plaintext_secrets,
    rule_prod_datastore,
    rule_prod_userstore_read_only,
    rule_prod_encryption_key,
    rule_prod_tryit,
    rule_prod_script_access,
    rule_prod_mediator_access,
    rule_prod_wsdl_secret,
    rule_prod_sensitive_query,
]


def _prod_unknowns(r: ScanResult) -> list[Unknown]:
    """Production-setup checks that ran but reached no verdict."""
    out: list[Unknown] = []
    if "config" in r.sections and r.config is not None and r.config.error:
        out.append(Unknown("config", "deployment.toml: not reviewed",
                           f"{r.config.error}. None of the configuration checks ran."))
    p = _prod(r)
    if p is None:
        return out
    if not p.outside:
        why = ("Only a scan from outside the DMZ can tell whether they are blocked there. "
               "Rerun from a host outside it, with --outside.")
        out.append(Unknown("prod-admin-exposed", "Admin interfaces: not checked from outside "
                           "the DMZ", why))
        out.append(Unknown("prod-internal-ports", "Internal ports: not checked from outside "
                           "the DMZ", why))
    if rule_prod_default_keystore(r) is None and p.certs:
        errors = "; ".join(f"port {c.port}: {c.error}" for c in p.certs if c.error)
        out.append(Unknown("prod-default-keystore", "Default keystore: not checked",
                           f"No certificate could be read ({errors})."))
    cr = p.credentials
    if cr is not None and cr.accepted is None and rule_prod_default_credentials(r) is None:
        what = cr.error or f"answered {cr.status}, neither accepted nor refused"
        out.append(Unknown("prod-default-credentials", "Default credentials: unknown",
                           f"GET {cr.path} with the default credentials: {what}. It was "
                           "not retried, to avoid locking the account."))
    if p.portal_paths and rule_prod_frame_ancestors(r) is None:
        seen = "; ".join(f"{x.path}: {x.error or x.status}" for x in p.portal_paths)
        out.append(Unknown("prod-frame-ancestors", "Portal framing: not checked",
                           f"No portal page was received in full ({seen})."))
    if rule_prod_default_ports(r) is None:
        out.append(Unknown(
            "prod-default-ports", "Port offset: unknown",
            f"The scanned port {p.scanned_port} is not one of the product's ports (a load "
            "balancer's, perhaps), so the product's ports were probed with no offset. Give "
            "the offset with --port-offset, or a copy of deployment.toml."))
    return out


RULES = [
    rule_legacy_protocols,
    rule_tls12,
    rule_tls13,
    rule_renegotiation,
    rule_compression,
    rule_insecure_ciphers,
    rule_3des,
    rule_forward_secrecy,
    rule_cbc,
    rule_server_order,
    rule_dh_params,
    rule_mozilla,
    rule_pqc,
    rule_cert_trust,
    rule_cert_hostname,
    rule_cert_expiry,
    rule_cert_lifespan,
    rule_cert_key,
    rule_cert_signature,
    rule_server_header,
    rule_hsts,
    *PROD_RULES,
]

CERT_FINDING_IDS = frozenset({
    "cert-trust", "cert-hostname", "cert-expiry", "cert-lifespan", "cert-key",
    "cert-signature",
})

# Production-setup finding ids: vendor production security guidelines (WSO2 for now),
# measured over the network by the prod-setup test or read from a copy of the
# product's configuration file (--config).
PROD_FINDING_IDS = frozenset({
    "prod-default-keystore", "prod-default-credentials", "prod-client-credentials",
    "prod-plain-http", "prod-admin-exposed", "prod-internal-ports", "prod-frame-ancestors",
    "prod-default-ports", "prod-plaintext-secrets", "prod-datastore",
    "prod-userstore-read-only", "prod-encryption-key", "prod-tryit", "prod-script-access",
    "prod-mediator-access", "prod-wsdl-secret", "prod-sensitive-query",
})

# Finding ids that can be red or orange: what knowledge-base fixes refer to.
FINDING_IDS = frozenset({
    "legacy-protocols", "tls12", "tls13", "insecure-ciphers", "3des",
    "forward-secrecy", "cbc", "server-order", "dh-params", "mozilla-intermediate",
    "pqc", "server-header", "no-tls", "renegotiation", "compression", "hsts",
}) | CERT_FINDING_IDS | PROD_FINDING_IDS

# Scanner sections that evaluate each finding id (any one of them is enough), so
# that --compare can tell a finding the baseline did not check from a new problem.
# "no-tls" is evaluated by every scan.
FINDING_SECTIONS = {
    "legacy-protocols": {"versions", "ciphers"}, "tls12": {"versions", "ciphers"},
    "tls13": {"versions", "ciphers", "groups"},
    "renegotiation": {"versions"}, "compression": {"versions"},
    **{fid: {"ciphers"} for fid in ("insecure-ciphers", "3des", "forward-secrecy", "cbc",
                                    "server-order", "dh-params")},
    "mozilla-intermediate": {"ciphers", "groups"},
    "pqc": {"groups"}, "server-header": {"http"}, "hsts": {"http"},
    **{fid: {"certs"} for fid in CERT_FINDING_IDS},
}
# The same for the production-setup ids: the network probes ("prodsetup") or the
# review of a copied deployment.toml ("config").
_PROD_BOTH = ("prod-default-keystore", "prod-default-credentials", "prod-plain-http",
              "prod-default-ports")
_PROD_NETWORK = ("prod-admin-exposed", "prod-internal-ports", "prod-frame-ancestors")
PROD_FINDING_SECTIONS = {
    **{fid: {"prodsetup", "config"} for fid in _PROD_BOTH},
    **{fid: {"prodsetup"} for fid in _PROD_NETWORK},
    **{fid: {"config"} for fid in PROD_FINDING_IDS - set(_PROD_BOTH) - set(_PROD_NETWORK)},
}
FINDING_SECTIONS.update(PROD_FINDING_SECTIONS)
# Findings built from several sections: evaluated in full only when every one of
# these sections that the new scan ran also ran in the baseline. A --tests pqc
# baseline saw only the groups part of mozilla-intermediate, not the cipher part.
FINDING_INPUTS = {"mozilla-intermediate": {"ciphers", "groups"}}


def evaluate(result: ScanResult) -> list[Finding]:
    """Run all rules; return findings sorted red, orange, green. A review of a copied
    configuration file alone (no target scanned) has no TLS handshake to report."""
    scanned = bool(result.sections & set(SECTIONS))
    if scanned and not any(result.protocols.values()):
        return [Finding(
            "no-tls", Severity.MUST, "No TLS handshake possible",
            " ".join(result.notes),
            fix="Check the host and port, and that the service speaks TLS directly "
                "(not STARTTLS).",
        )]
    findings = [f for rule in RULES if (f := rule(result)) is not None]
    return sorted(findings, key=lambda f: -f.severity)


def verdict(findings: list[Finding]) -> Severity:
    return max((f.severity for f in findings), default=Severity.OK)
