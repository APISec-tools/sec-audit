"""Turn a ScanResult into red / orange / green findings.

Each rule is a small function. To change a threshold or a severity, edit
the rule; RULES at the bottom lists them in report order.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import IntEnum

from .constants import (
    BROKEN_SIGNATURES,
    CERT_EXPIRY_WARN_DAYS,
    DEPRECATED_VERSIONS,
    GROUPS_BY_CODE,
    MIN_EC_KEY_BITS,
    MOZILLA_CERT_CURVES,
    MOZILLA_CERT_SIGNATURES,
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
from .scanner import ScanResult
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
    pass them (forward secret + AEAD) are listed here, plus FFDHE groups in TLS 1.3.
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
        if ok and g.bits:
            extras.append((f"TLS 1.3 group: {g.name}", "DHE"))
    ref = f"Server Side TLS {MOZILLA_VERSION}"
    if extras:
        keys = [k for k in _MOZILLA_REASONS if any(k == e[1] for e in extras)]
        detail = ("These pass the checks above, but Mozilla's Intermediate profile ("
                  + ref + ") leaves them out. " + "; ".join(_MOZILLA_REASONS[k] for k in keys)
                  + ".")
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


def rule_cert_key(r: ScanResult) -> Finding | None:
    c = _cert(r)
    if c is None:
        return None
    label = c.key_label()
    ref = f"Mozilla Intermediate ({MOZILLA_VERSION}) allows ECDSA keys on P-256 or P-384 " \
          f"and RSA keys of at least {MOZILLA_RSA_KEY_SIZE} bits, and recommends ECDSA P-256."
    fix = _REISSUE + ("Generate the new key as ECDSA P-256 (recommended) or RSA "
                      f"{MOZILLA_RSA_KEY_SIZE} bits or more.")
    if c.key_type == "RSA" and c.key_bits and c.key_bits >= MOZILLA_RSA_KEY_SIZE:
        return Finding("cert-key", Severity.OK, f"Certificate key: {label}",
                       "Allowed by Mozilla Intermediate. Mozilla recommends ECDSA P-256 keys, "
                       "which make smaller certificates and faster handshakes.")
    if c.key_type == "EC" and c.curve in MOZILLA_CERT_CURVES:
        return Finding("cert-key", Severity.OK, f"Certificate key: {label}")
    if c.key_type in ("RSA", "RSA-PSS") and (c.key_bits or 0) < MOZILLA_RSA_KEY_SIZE:
        return Finding(
            "cert-key", Severity.MUST, f"Weak certificate key: {label}",
            ref + " RSA keys under 2048 bits are within reach of well-funded attackers, and "
            "NIST disallowed them for signatures after 2013 (SP 800-131A).",
            [f"Subject: {c.subject}", f"Key: {label}"], fix,
        )
    if c.key_type == "EC" and c.key_bits and c.key_bits < MIN_EC_KEY_BITS:
        return Finding(
            "cert-key", Severity.MUST, f"Weak certificate key: {label}",
            ref + f" Elliptic-curve keys under {MIN_EC_KEY_BITS} bits give less than the "
            "112-bit security that NIST requires (SP 800-131A), the level of RSA 2048.",
            [f"Subject: {c.subject}", f"Key: {label}"], fix,
        )
    if c.key_type == "DSA":
        return Finding(
            "cert-key", Severity.MUST, f"Obsolete certificate key: {label}",
            ref + " TLS 1.3 removed DSA (RFC 9846, section 1.3), and publicly trusted "
            "CAs no longer issue DSA certificates.",
            [f"Subject: {c.subject}", f"Key: {label}"], fix,
        )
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
    c = _cert(r)
    if c is None:
        return None
    fix = _REISSUE + "Ask for a signature with SHA-256 (RSA) or ECDSA with SHA-256 or SHA-384."
    # A dotted OID, alone or as the hash of RSASSA-PSS: not in constants.SIGNATURE_OIDS
    # or HASH_OIDS, so tlsscan cannot tell whether it is broken.
    unknown = c.sig_alg.rsplit(" ", 1)[-1][:1].isdigit()
    if c.sig_alg in MOZILLA_CERT_SIGNATURES:
        return Finding("cert-signature", Severity.OK, f"Certificate signature: {c.sig_alg}")
    if c.sig_alg in BROKEN_SIGNATURES:
        return Finding(
            "cert-signature", Severity.MUST,
            f"Certificate signed with a broken hash: {c.sig_alg}",
            "MD5 and SHA-1 have practical collision attacks (for SHA-1: SHAttered, "
            "https://shattered.io/), so a certificate with the same signature can be forged. "
            "Browsers reject SHA-1 certificates.",
            [f"Signature algorithm: {c.sig_alg}", f"Issuer: {c.issuer}"], fix,
        )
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
_PRODUCT_RE = re.compile(r"\b(?:" + "|".join([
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
]) + r")\b", re.IGNORECASE)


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
    h = r.http
    if h is not None and h.error:
        out.append(Unknown("server-header", "Server header: not checked",
                           f"{h.error}. If this port does not carry HTTP, scan it with the "
                           "scheme of its protocol (e.g. ldaps://, smtps://, or tls:// for "
                           "others): the header check then does not run."))
    elif h is not None and h.code in GATEWAY_ERRORS and rule_server_header(r) is None:
        out.append(Unknown(
            "server-header", f"Server header: unknown (HTTP {h.code} {GATEWAY_ERRORS[h.code]})",
            f"GET / returned HTTP {h.code}, a gateway error: a proxy or load balancer "
            "answered because the application did not, so the application's own "
            "headers were not seen. Rescan when the application is up."))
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
    return out


def rule_server_header(r: ScanResult) -> Finding | None:
    if r.http is None or r.http.error:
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
    if gateway and not (versioned or named):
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


RULES = [
    rule_legacy_protocols,
    rule_tls12,
    rule_tls13,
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
]

CERT_FINDING_IDS = frozenset({
    "cert-trust", "cert-hostname", "cert-expiry", "cert-lifespan", "cert-key",
    "cert-signature",
})

# Finding ids that can be red or orange: what knowledge-base fixes refer to.
FINDING_IDS = frozenset({
    "legacy-protocols", "tls12", "tls13", "insecure-ciphers", "3des",
    "forward-secrecy", "cbc", "server-order", "dh-params", "mozilla-intermediate",
    "pqc", "server-header", "no-tls",
}) | CERT_FINDING_IDS

# Scanner sections that evaluate each finding id (any one of them is enough), so
# that --compare can tell a finding the baseline did not check from a new problem.
# "no-tls" is evaluated by every scan.
FINDING_SECTIONS = {
    "legacy-protocols": {"versions", "ciphers"}, "tls12": {"versions", "ciphers"},
    "tls13": {"versions", "ciphers", "groups"},
    **{fid: {"ciphers"} for fid in ("insecure-ciphers", "3des", "forward-secrecy", "cbc",
                                    "server-order", "dh-params")},
    "mozilla-intermediate": {"ciphers", "groups"},
    "pqc": {"groups"}, "server-header": {"http"},
    **{fid: {"certs"} for fid in CERT_FINDING_IDS},
}
# Findings built from several sections: evaluated in full only when every one of
# these sections that the new scan ran also ran in the baseline. A --tests pqc
# baseline saw only the groups part of mozilla-intermediate, not the cipher part.
FINDING_INPUTS = {"mozilla-intermediate": {"ciphers", "groups"}}


def evaluate(result: ScanResult) -> list[Finding]:
    """Run all rules; return findings sorted red, orange, green."""
    if not any(result.protocols.values()):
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
