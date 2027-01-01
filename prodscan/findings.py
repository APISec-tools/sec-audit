"""The production-setup findings (`prod-*`): what the vendor's production security
guidelines ask for (WSO2 for now), measured by the network probes (prodsetup.py,
the "prodsetup" section) or read from a copy of deployment.toml (configreview.py,
the "config" section). A finding both can see merges their evidence; it is as
severe as the worst of them.

These rules run with tlsscan's own (tlsscan.findings) through the extension that
prodscan attaches to the scan result (extension.py): they read the probes' results
and the configuration review from it."""

from __future__ import annotations

from tlsscan.findings import Finding, Severity, Unknown
from tlsscan.scanner import ScanResult

# The extension's name: its key in ScanResult.extensions and in the JSON report
NAME = "prod_setup"

# The sections prodscan adds to ScanResult.sections
PRODSETUP, CONFIG = "prodsetup", "config"

_CONFIG_SEVERITY = {"red": Severity.MUST, "orange": Severity.COULD}
_GUIDELINE = "The vendor's production security guidelines ask for this."

Measured = list[tuple[Severity, str]]


def _ext(r: ScanResult):
    return r.extensions.get(NAME)


def _prod(r: ScanResult):
    ext = _ext(r)
    return ext.prod if ext is not None and PRODSETUP in r.sections else None


def _config(r: ScanResult):
    ext = _ext(r)
    c = ext.config if ext is not None and CONFIG in r.sections else None
    return c if c is not None and c.error is None else None

def _port_label(port: int, default_port: int, name: str, offset: int) -> str:
    base = f" = {default_port} + offset {offset}" if offset else ""
    return f"port {port} ({name}{base})"


def _prod_finding(r: ScanResult, fid: str, measured: Measured | None, bad: str, good: str,
                  detail: str, fix: str) -> Finding | None:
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
            # Deliberately blocked, a timeout included: a firewall or a path filter in
            # front (WAF, proxy) may drop the request instead of refusing or answering
            # 403. The evidence keeps the error ("no answer (timeout …)"), so a reader
            # can tell a dropped request from a refused one.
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


# ProdSetupResult.offset_from when the probes took the offset from the review
OFFSET_FROM_CONFIG = "deployment.toml"


def rule_prod_default_ports(r: ScanResult) -> Finding | None:
    p = _prod(r)
    measured: Measured | None = None
    # An offset the probes took from deployment.toml is what the review read, not
    # something the network showed: it counts only with the review's section (and
    # --compare, judging with a baseline's sections, must not see it without).
    if p is not None and p.offset_known and (p.offset_from != OFFSET_FROM_CONFIG
                                             or CONFIG in r.sections):
        measured = [(Severity.COULD if p.offset == 0 else Severity.OK,
                     f"port offset {p.offset} (from {p.offset_from})")]
    return _prod_finding(
        r, "prod-default-ports", measured,
        "The product runs on its default ports",
        "The product runs on ports other than its defaults",
        "Default ports tell an attacker which product listens and make it easy to find. "
        + _GUIDELINE,
        "Set a port offset, and update the load balancer, firewall rules and client URLs.")


def _config_rule(r: ScanResult, fid: str, bad: str, good: str, detail: str,
                 fix: str) -> Finding | None:
    return _prod_finding(r, fid, None, bad, good, detail + " " + _GUIDELINE, fix)


def rule_prod_plaintext_secrets(r: ScanResult) -> Finding | None:
    return _config_rule(
        r, "prod-plaintext-secrets", "Secrets in plain text in the configuration",
        "No secret in plain text in the configuration",
        "Anyone who reads the file, or a backup or copy of it, gets these secrets.",
        "Encrypt them with Secure Vault (the cipher tool) and refer to them as "
        "$secret{alias}, or read them from the environment.")


def rule_prod_commented_secrets(r: ScanResult) -> Finding | None:
    return _prod_finding(
        r, "prod-commented-secrets", None,
        "Secrets in commented-out configuration lines",
        "No secret in a commented-out configuration line",
        "Commented-out lines keep their values in plain text. The cipher tool encrypts only "
        "live values, so these stay readable in the file and in every copy or backup of it. "
        "The vendor's production security guidelines ask for the passwords in configuration "
        "files to be encrypted, which these cannot be.",
        "Delete the commented-out lines. If a value was ever a real secret, change it as "
        "well.")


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
        "No read-write LDAP or Active Directory user store in deployment.toml",
        "A product that only needs to read users should not be able to change the "
        "directory.",
        "Use the read-only user store type.")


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
    rule_prod_commented_secrets,
    rule_prod_datastore,
    rule_prod_userstore_read_only,
    rule_prod_encryption_key,
    rule_prod_tryit,
    rule_prod_script_access,
    rule_prod_mediator_access,
    rule_prod_wsdl_secret,
    rule_prod_sensitive_query,
]

# Production-setup finding ids
PROD_FINDING_IDS = frozenset({
    "prod-default-keystore", "prod-default-credentials", "prod-client-credentials",
    "prod-plain-http", "prod-admin-exposed", "prod-internal-ports", "prod-frame-ancestors",
    "prod-default-ports", "prod-plaintext-secrets", "prod-commented-secrets", "prod-datastore",
    "prod-userstore-read-only", "prod-encryption-key", "prod-tryit", "prod-script-access",
    "prod-mediator-access", "prod-wsdl-secret", "prod-sensitive-query",
})

# The sections that evaluate each id (for --compare, see tlsscan.findings
# FINDING_SECTIONS): the network probes ("prodsetup") or the review of a copied
# deployment.toml ("config").
_PROD_BOTH = ("prod-default-keystore", "prod-default-credentials", "prod-plain-http",
              "prod-default-ports")
_PROD_NETWORK = ("prod-admin-exposed", "prod-internal-ports", "prod-frame-ancestors")
PROD_FINDING_SECTIONS = {
    **{fid: {PRODSETUP, CONFIG} for fid in _PROD_BOTH},
    **{fid: {PRODSETUP} for fid in _PROD_NETWORK},
    **{fid: {CONFIG} for fid in PROD_FINDING_IDS - set(_PROD_BOTH) - set(_PROD_NETWORK)},
}
# The findings that merge the probes' evidence with the review's (see
# tlsscan.findings FINDING_INPUTS): --compare judges them again with only the sections
# the baseline ran, so that a review the baseline did not have is not a regression.
PROD_FINDING_INPUTS = {fid: {PRODSETUP, CONFIG} for fid in _PROD_BOTH}

def prod_unknowns(r: ScanResult) -> list[Unknown]:
    """Production-setup checks that ran but reached no verdict."""
    out: list[Unknown] = []
    ext = _ext(r)
    cfg = ext.config if ext is not None and CONFIG in r.sections else None
    if cfg is not None and cfg.error:
        out.append(Unknown("config", "deployment.toml: not reviewed",
                           f"{cfg.error}. None of the configuration checks ran."))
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
        if p.offset_known:  # from a deployment.toml this report does not review
            out.append(Unknown(
                "prod-default-ports", "Port offset: from the configuration review",
                f"The probes used the port offset {p.offset} of deployment.toml, which this "
                "report does not review: in a fleet run, the review is reported with the "
                "system's first target, which judges the offset."))
        else:
            out.append(Unknown(
                "prod-default-ports", "Port offset: unknown",
                f"The scanned port {p.scanned_port} is not one of the product's ports (a "
                "load balancer's, perhaps), so the product's ports were probed with no "
                "offset. Give the offset with --port-offset, or a copy of deployment.toml."))
    return out
