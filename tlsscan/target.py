"""What to scan: scheme://host[:port]. The scheme names the protocol on the port.

tlsscan speaks TLS from the first byte of the connection, so it can scan any
protocol that does the same (implicit TLS). The scheme says whether HTTP runs
inside it, which decides whether the HTTP header check makes sense, and gives the
default port. Protocols that start in plaintext and upgrade later (STARTTLS) are
refused with a pointer to their implicit-TLS variant, and so is plain http://.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Scheme:
    name: str
    port: int | None  # default port; None: the target must give one
    http: bool        # HTTP runs inside the TLS connection
    protocol: str


# Implicit TLS: the TLS handshake comes first. Ports are the IANA assignments.
SCHEMES = {s.name: s for s in (
    Scheme("https", 443, True, "HTTP over TLS"),
    Scheme("wss", 443, True, "WebSocket over TLS (starts as HTTPS)"),
    Scheme("ftps", 990, False, "FTP over implicit TLS (as in curl's ftps://)"),
    Scheme("ldaps", 636, False, "LDAP over TLS"),
    Scheme("smtps", 465, False, "SMTP submission over implicit TLS (RFC 8314)"),
    Scheme("imaps", 993, False, "IMAP over TLS"),
    Scheme("pop3s", 995, False, "POP3 over TLS"),
    Scheme("nntps", 563, False, "NNTP over TLS"),
    Scheme("ircs", 6697, False, "IRC over TLS"),
    Scheme("mqtts", 8883, False, "MQTT over TLS"),
    Scheme("amqps", 5671, False, "AMQP over TLS"),
    Scheme("sips", 5061, False, "SIP over TLS"),
    Scheme("tls", None, False, "any other protocol over TLS (give the port)"),
)}

# Plaintext first, then an upgrade to TLS on the same connection: not supported.
STARTTLS = {
    "ftp": ("AUTH TLS (explicit FTPS)", "ftps"),
    "smtp": ("STARTTLS", "smtps"),
    "submission": ("STARTTLS", "smtps"),
    "imap": ("STARTTLS", "imaps"),
    "pop3": ("STLS", "pop3s"),
    "ldap": ("the StartTLS operation", "ldaps"),
    "nntp": ("STARTTLS", "nntps"),
    "xmpp": ("STARTTLS", None),
    "postgres": ("SSLRequest", None),
    "postgresql": ("SSLRequest", None),
    "mysql": ("its SSL request", None),
}


class TargetError(ValueError):
    """The target cannot be scanned; the message says why and what to use instead."""


@dataclass(frozen=True)
class Target:
    scheme: Scheme
    host: str
    port: int

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme.name}://{host}:{self.port}"


def host_name_error(name: str) -> str | None:
    """Why `name` cannot be resolved or sent as SNI, or None. IP addresses pass;
    a DNS name must encode with IDNA: labels of 1 to 63 characters, 253 in all."""
    try:
        ipaddress.ip_address(name.strip("[]"))
        return None
    except ValueError:
        pass
    shown = repr(name) if len(name) <= 80 else repr(name[:80]) + "…"
    try:
        # Encode the name as given, as resolution and SNI will: the codec accepts one
        # trailing dot (a fully qualified name) and refuses a second (an empty label).
        encoded = name.encode("idna").removesuffix(b".")
    except UnicodeError:  # the codec's wording varies between Python versions
        return (f"{shown} is not a valid host name: each dot-separated label needs 1 to "
                "63 characters")
    if not encoded or len(encoded) > 253:
        return f"{shown} is not a valid host name: it must have 1 to 253 characters"
    return None


def _examples() -> str:
    return ", ".join(f"{s}://" for s in SCHEMES)


def parse_target(target: str, port: int | None = None) -> Target:
    """Parse scheme://host[:port][/path]; `port` (from -p) overrides the URL's port."""
    t = target.strip()
    if "://" not in t:
        raise TargetError(
            f"give the protocol with the target, e.g. https://{t or 'example.com'} or "
            f"ldaps://{t or 'ldap.example.com'}. Schemes: {_examples()}")
    try:
        parts = urlsplit(t)
        url_port = parts.port
    except ValueError as e:
        raise TargetError(f"invalid target {target!r}: {e}") from e
    name = parts.scheme.lower()
    if name == "http":
        raise TargetError(f"{target} is plain HTTP: there is no TLS to test. "
                          "Did you mean https://?")
    if name in STARTTLS:
        how, implicit = STARTTLS[name]
        hint = (f" For {name.upper()} over implicit TLS, use {implicit}:// (port "
                f"{SCHEMES[implicit].port})." if implicit else "")
        raise TargetError(f"{name}:// starts in plaintext and upgrades to TLS with {how}, "
                          f"which tlsscan does not support yet.{hint}")
    scheme = SCHEMES.get(name)
    if scheme is None:
        raise TargetError(f"unknown scheme {name}://. Schemes: {_examples()}")
    host = parts.hostname
    if not host:
        raise TargetError(f"invalid target {target!r}: no host")
    problem = host_name_error(host)
    if problem:
        raise TargetError(problem)
    # `is not None`, not `or`: port 0 must be refused, not replaced by the default.
    chosen = next((p for p in (port, url_port, scheme.port) if p is not None), None)
    if chosen is None:
        raise TargetError(f"{name}:// has no default port: give one, e.g. {name}://{host}:8443")
    if not 0 < chosen < 65536:
        raise TargetError(f"invalid port {chosen}")
    return Target(scheme, host, chosen)
