"""prodscan's network probes: what a product's production security
guidelines leave visible on the network.

Everything here is read-only and sends no parameters:

- a TLS handshake on each TLS port of the product's profile, to read the
  certificate it serves (is it the one the product ships with?);
- a TCP connect to each plain-HTTP port, then one `GET /` if it accepts;
- an unauthenticated `GET` of each portal path (framing headers), and, only when the
  scan runs from outside the DMZ, of each admin path;
- only from outside the DMZ, a TCP connect to each internal port, sending nothing;
- only when the user opts in, one `GET` with the product's published default
  credentials, never retried.

What the probes find becomes findings elsewhere (findings.py); this module only
measures. Everything the server sends is cleaned before it is stored.
"""

from __future__ import annotations

import base64
import socket
import ssl
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field

from tlsscan import __version__ as tlsscan_version
from tlsscan.scanner import get_head, host_header, parse_head, permissive_context
from tlsscan.text import clean_server_text, truncate
from tlsscan.x509 import CertInfo, X509Error, parse_certificate

from . import __version__
from .kb import CredentialsProbe, DefaultCert, ProdPath, ProdPort, ProdProfile

# What every HTTP request of prodscan says it is: its probes', and tlsscan's GET /
# when prodscan runs it, so that a server's logs tell prodscan from tlsscan
USER_AGENT = f"prodscan/{__version__} (tlsscan/{tlsscan_version})"

# Response headers the path probes keep (lower case)
_KEPT_HEADERS = ("location", "content-security-policy", "x-frame-options", "www-authenticate")
MAX_OFFSET = 100  # a port offset larger than this is not worked out from the target port


@dataclass
class PathProbe:
    """The response to an unauthenticated GET of one path of the profile."""
    path: str
    name: str
    roles: tuple[str, ...]
    status: str = ""                # status line, cleaned
    code: int | None = None
    location: str | None = None     # cleaned
    csp: list[str] = field(default_factory=list)      # Content-Security-Policy values, cleaned
    # Sources of each policy's frame-ancestors directive, in policy order; a policy
    # without the directive contributes nothing. Cleaned.
    frame_ancestors: list[list[str]] = field(default_factory=list)
    frame_options: str | None = None  # X-Frame-Options, cleaned
    cut_off: bool = False           # the head ended early: a missing header proves nothing
    error: str | None = None        # no HTTP response


@dataclass
class PortProbe:
    """A port of the profile, at the port offset."""
    port: int                       # the port probed
    default_port: int               # the profile's port it stands for
    role: str
    name: str
    severity: str = "red"
    open: bool | None = None        # accepted a TCP connection; None: not probed
    detail: str = ""                # refused, no answer (filtered), or the error, cleaned
    http_status: str | None = None  # plain-http ports: status line of GET /, cleaned
    http_error: str | None = None   # plain-http ports: open, but no HTTP response


@dataclass
class CertProbe:
    """The certificate a TLS port of the profile serves."""
    port: int
    default_port: int
    name: str
    info: CertInfo | None = None
    default_match: str | None = None  # why it is the product's shipped certificate
    error: str | None = None          # no handshake, or the certificate could not be read


@dataclass
class CredentialsResult:
    """The one request with the product's published default credentials."""
    path: str
    username: str                   # the default user name (public; the password is never kept)
    status: str = ""
    code: int | None = None
    error: str | None = None

    @property
    def accepted(self) -> bool | None:
        """True: the defaults work. False: refused (401/403). None: no verdict."""
        if self.code is None:
            return None
        if 200 <= self.code < 300:
            return True
        return False if self.code in (401, 403) else None


@dataclass
class ProdSetupResult:
    offset: int
    offset_from: str                # where the offset came from, e.g. "deployment.toml"
    outside: bool                   # the scan ran from outside the DMZ
    paths_port: int = 0             # the port the paths and the credentials probe went to
    offset_known: bool = True       # False: assumed 0, the scanned port telling nothing
    scanned_port: int = 0
    frame_ancestors_none_breaks: bool = False  # from the profile: 'none' breaks the product
    certs: list[CertProbe] = field(default_factory=list)
    plain_http: list[PortProbe] = field(default_factory=list)
    internal_ports: list[PortProbe] = field(default_factory=list)  # probed only from outside
    admin_paths: list[PathProbe] = field(default_factory=list)     # probed only from outside
    portal_paths: list[PathProbe] = field(default_factory=list)
    credentials: CredentialsResult | None = None  # None: not tried (no opt-in)
    notes: list[str] = field(default_factory=list)


# --- pure helpers ---------------------------------------------------------------------


def port_offset(target_port: int, profile: ProdProfile) -> int | None:
    """The port offset the target port shows: its distance above the nearest TLS
    port of the profile, if under MAX_OFFSET; otherwise None (a load balancer on 443,
    say, tells nothing about the offset behind it)."""
    gaps = [target_port - p.port for p in profile.ports_with("tls")
            if 0 <= target_port - p.port < MAX_OFFSET]
    return min(gaps, default=None)


def paths_port(target_port: int, offset: int, profile: ProdProfile) -> int:
    """The port to request the profile's paths on: the scanned port, unless it is
    another port of the product (the API gateway, say), which does not serve the
    consoles and portals; then the servlet port, base_port + offset. A port the
    profile does not know (443 on a load balancer, say) is taken to front them."""
    others = {p.port + offset for p in profile.ports if p.port != profile.base_port}
    return profile.base_port + offset if target_port in others else target_port


def default_cert_match(info: CertInfo, certs: list[DefaultCert]) -> str | None:
    """Why `info` is a certificate the product ships with, or None: its fingerprint
    is a known one, or it is self-signed with every subject attribute of an entry."""
    fingerprint = info.sha256.replace(":", "").upper()
    for c in certs:
        if fingerprint in c.sha256:
            return "its SHA-256 fingerprint is that of the certificate the product ships with"
    for c in certs:
        if c.subject and info.self_issued and all(
                info.subject_attrs.get(k) == v for k, v in c.subject):
            names = ", ".join(f"{k}={v}" for k, v in c.subject)
            return f"it is self-signed for {names}, as the certificate the product ships with"
    return None


def frame_ancestors(policy: str) -> list[str] | None:
    """The sources of the frame-ancestors directive of one Content-Security-Policy
    value, lower-cased, or None if the policy has none. Of a repeated directive,
    browsers use the first (CSP Level 3, 2.2.1)."""
    for directive in policy.split(";"):
        name, _, value = directive.strip().partition(" ")
        if name.lower() == "frame-ancestors":
            return [s.lower() for s in value.split()]
    return None


def contacts(profile: ProdProfile, port: int, offset: int, *, outside: bool,
             try_credentials: bool) -> list[tuple[str, list[str]]]:
    """What ProdProber.run would contact, for a dry run: (what is sent, the ports or
    paths), in run order. Keep in step with run()."""
    web = paths_port(port, offset, profile)

    def ports(role: str) -> list[str]:
        return [f"{p.port + offset} ({p.name})" for p in profile.ports_with(role)]

    def paths(role: str, skip: tuple[str, ...] = ()) -> list[str]:
        return [f"{web} {p.path}" for p in profile.paths_with(role) if p.path not in skip]

    portal = tuple(p.path for p in profile.paths_with("portal"))  # requested once

    out = [("TLS handshake (certificate read)", ports("tls")),
           ("TCP connect, then plain-HTTP GET /", ports("plain-http")),
           ("unauthenticated GET", paths("portal"))]
    if outside:
        out += [("unauthenticated GET (from outside the DMZ)", paths("admin", portal)),
                ("TCP connect only (from outside the DMZ)", ports("internal"))]
    cred = profile.credentials_probe
    if try_credentials and cred is not None:
        out.append(("ONE GET with the default credentials", [f"{web} {cred.path} as "
                                                             f"{cred.username}"]))
    return [(what, items) for what, items in out if items]


# --- probing ----------------------------------------------------------------------


ProgressFn = Callable[..., None]   # progress(step) or progress(step, detail)

# How often the progress says which internal ports are still silent
WAIT_TICK = 1.0


class ProdProber:
    """Runs the prod-setup probes against one host. `port` is the scanned port, whose
    paths are requested; `sni` names the host in TLS and in the Host header.

    `workers`: at most that many internal ports are probed at once. None (not set by
    the user): all of them at once. A port behind a firewall that drops connections
    answers only when the timeout runs out, so probing them in rounds would add a
    timeout per round; they are few, and a probe sends nothing."""

    def __init__(self, host: str, ip: str, port: int, sni: str | None = None,
                 timeout: float = 5.0, workers: int | None = None,
                 progress: ProgressFn | None = None, user_agent: str = USER_AGENT):
        self.host = host
        self.user_agent = user_agent
        self.ip = ip
        self.port = port
        self.sni = sni if sni is not None else host
        self.timeout = timeout
        self.workers = None if workers is None else max(1, workers)
        self.progress = progress or (lambda *_: None)
        self.wait_tick = WAIT_TICK

    def run(self, profile: ProdProfile, *, offset: int | None = None,
            offset_from: str = "given", outside: bool = False,
            try_credentials: bool = False) -> ProdSetupResult:
        """`offset`: the product's port offset, from the system's description (`offset_from`
        names where: the inventory, the command line, deployment.toml). None: worked
        out from the scanned port, which only works when that is a product port."""
        known = True
        if offset is None:
            offset, offset_from = port_offset(self.port, profile), "the scanned port"
            if offset is None:
                offset, known = 0, False
                offset_from = (f"assumed: the scanned port {self.port} is not one of the "
                               "product's ports")
        web = paths_port(self.port, offset, profile)
        out = ProdSetupResult(offset=offset, offset_from=offset_from, outside=outside,
                              paths_port=web, offset_known=known, scanned_port=self.port,
                              frame_ancestors_none_breaks=profile.frame_ancestors_none_breaks)
        out.notes.append(f"profile ports probed with a port offset of {offset} "
                         f"(from {offset_from})")
        if web != self.port:
            scanned = next(p.name for p in profile.ports if p.port + offset == self.port)
            out.notes.append(f"paths requested on port {web} ({profile.base_port} + offset "
                             f"{offset}), not on the scanned port {self.port}: that is the "
                             f"{scanned}, which does not serve them")

        self.progress("production setup: certificates")
        out.certs = [self.probe_cert(p, offset, profile.default_certs)
                     for p in profile.ports_with("tls")]

        self.progress("production setup: plain-HTTP ports")
        out.plain_http = [self.probe_plain_http(p, offset)
                          for p in profile.ports_with("plain-http")]

        # A path with both roles is requested once
        responses: dict[str, PathProbe] = {}

        def probe(p: ProdPath) -> PathProbe:
            if p.path not in responses:
                responses[p.path] = self.probe_path(p, web)
            return responses[p.path]

        self.progress("production setup: portals")
        out.portal_paths = [probe(p) for p in profile.paths_with("portal")]

        if outside:
            step = "production setup: admin paths and internal ports"
            self.progress(step)
            internal = profile.ports_with("internal")
            size = len(internal) if self.workers is None else min(self.workers, len(internal))
            with ThreadPoolExecutor(max(1, size)) as pool:
                # The ports wait in the background while the paths are requested
                futures = [pool.submit(self.probe_port, p, offset) for p in internal]
                out.admin_paths = [probe(p) for p in profile.paths_with("admin")]
                self._wait_for_ports(step, futures)
                out.internal_ports = [f.result() for f in futures]
        else:
            out.notes.append("admin paths and internal ports were not probed: they matter "
                             "from outside the DMZ, and the scan was not run from there")

        if try_credentials and profile.credentials_probe is not None:
            self.progress("production setup: default credentials (one request)")
            out.credentials = self.probe_credentials(profile.credentials_probe, web)
        return out

    def _wait_for_ports(self, step: str, futures: list) -> None:
        """Wait for the port probes, saying every tick how many have not answered:
        a firewall that drops connections answers only with silence, until the
        timeout, and the run should not look stuck meanwhile."""
        pending = set(futures)
        while pending:
            _, pending = wait(pending, timeout=self.wait_tick)
            if pending:
                self.progress(step, f"{len(pending)} of {len(futures)} internal ports silent "
                                    f"so far, waiting up to {self.timeout:g} s (a firewall "
                                    "may be dropping the connections)")

    # One probe each

    def _connect(self, port: int) -> tuple[bool, str]:
        try:
            with socket.create_connection((self.ip, port), timeout=self.timeout):
                return True, "accepts connections"
        except ConnectionRefusedError:
            return False, "refused"
        except TimeoutError:
            return False, "no answer (filtered)"
        except OSError as e:
            return False, clean_server_text(str(e))

    def probe_port(self, p: ProdPort, offset: int) -> PortProbe:
        """TCP connect only: nothing is sent."""
        out = PortProbe(p.port + offset, p.port, p.role, p.name, p.severity)
        out.open, out.detail = self._connect(out.port)
        return out

    def probe_plain_http(self, p: ProdPort, offset: int) -> PortProbe:
        out = self.probe_port(p, offset)
        if not out.open:
            return out
        data, failure = get_head(self.ip, out.port, tls=False, timeout=self.timeout,
                                 host=host_header(self.sni or self.host, out.port, 80),
                                 user_agent=self.user_agent)
        head = parse_head(data, ())
        if head is None:
            out.http_error = failure or "no HTTP response to GET /"
        else:
            out.http_status = head.status
        return out

    def probe_cert(self, p: ProdPort, offset: int, certs: list[DefaultCert]) -> CertProbe:
        out = CertProbe(p.port + offset, p.port, p.name)
        try:
            with socket.create_connection((self.ip, out.port), timeout=self.timeout) as raw, \
                    permissive_context().wrap_socket(raw, server_hostname=self.sni or None) as tls:
                der = tls.getpeercert(binary_form=True)
        except (OSError, ValueError, ssl.SSLError) as e:
            out.error = f"no TLS handshake: {clean_server_text(str(e))}"
            return out
        if not der:
            out.error = "the server sent no certificate"
            return out
        try:
            out.info = parse_certificate(der)
        except X509Error as e:
            out.error = f"the certificate could not be read: {e}"
            return out
        out.default_match = default_cert_match(out.info, certs)
        return out

    def _get(self, port: int, path: str, headers: tuple[tuple[str, str], ...] = ()):
        data, failure = get_head(self.ip, port, server_name=self.sni, path=path,
                                 host=host_header(self.sni or self.host, port, 443),
                                 timeout=self.timeout, headers=headers,
                                 user_agent=self.user_agent)
        return parse_head(data, _KEPT_HEADERS), failure

    def probe_path(self, p: ProdPath, port: int) -> PathProbe:
        out = PathProbe(p.path, p.name, p.roles)
        head, failure = self._get(port, p.path)
        if head is None:
            out.error = failure or f"no HTTP response to GET {p.path}"
            return out
        out.status, out.code, out.cut_off = head.status, head.code, not head.complete
        location = head.values("location")
        out.location = clean_server_text(location[0]) if location else None
        frame_options = head.values("x-frame-options")
        out.frame_options = clean_server_text(frame_options[0]) if frame_options else None
        for policy in head.values("content-security-policy"):
            out.csp.append(clean_server_text(policy))
            sources = frame_ancestors(policy)
            if sources is not None:
                out.frame_ancestors.append([truncate(clean_server_text(s), 100) for s in sources])
        return out

    def probe_credentials(self, probe: CredentialsProbe, port: int) -> CredentialsResult:
        """One GET with HTTP Basic credentials. Never retried, whatever the outcome:
        a failed attempt may count towards locking the account."""
        token = base64.b64encode(f"{probe.username}:{probe.password}".encode()).decode()
        out = CredentialsResult(probe.path, probe.username)
        head, failure = self._get(port, probe.path, (("Authorization", f"Basic {token}"),))
        if head is None:
            out.error = failure or f"no HTTP response to GET {probe.path}"
        else:
            out.status, out.code = head.status, head.code
        return out
