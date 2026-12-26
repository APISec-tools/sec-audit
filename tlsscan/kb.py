"""Product knowledge base: product-specific TLS fixes loaded from TOML files.

One file per product (or per shared stack such as the Java runtime). Files are
read from, in order, with later files overriding earlier ones by product id:

  1. the built-in directory  tlsscan/kb/
  2. ~/.config/tlsscan/kb/   ($XDG_CONFIG_HOME honoured)
  3. every directory in $TLSSCAN_KB (os.pathsep-separated)
  4. every --kb DIR given on the command line

See tlsscan/kb/README.md for the file format.
"""

from __future__ import annotations

import difflib
import os
import re
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .configreview import RULE_SETS as CONFIG_RULE_SETS
from .findings import FINDING_IDS, PROD_FINDING_IDS, Finding, Severity
from .x509 import NAME_ATTRIBUTES

BUILTIN_DIR = Path(__file__).parent / "kb"
ENV_VAR = "TLSSCAN_KB"

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*$")
_TOP_KEYS = {"product", "components", "fixes", "prod_setup", "prod_checks"}
_PRODUCT_KEYS = {"id", "name", "versions", "extends", "reviewed", "docs", "kind", "description"}
_COMPONENT_KEYS = {"id", "name", "ports"}
_FIX_KEYS = {"id", "findings", "title", "source", "component", "file", "steps",
             "snippet", "lang", "notes", "applies_to"}
_PROD_SETUP_KEYS = {"guidelines", "base_port", "frame_ancestors_none_breaks", "ports", "paths",
                    "default_cert", "credentials_probe", "config_rules"}
_PROD_PORT_KEYS = {"port", "role", "name", "severity", "source", "notes"}
_PROD_PATH_KEYS = {"path", "roles", "name", "source", "notes"}
_DEFAULT_CERT_KEYS = {"subject", "sha256", "source", "notes"}
_CREDENTIALS_PROBE_KEYS = {"path", "username", "password", "source", "notes"}
_PROD_CHECK_KEYS = {"id", "section", "title", "source", "verified_by", "component", "manual",
                    "vm", "k8s", "applies_if", "notes", "disabled"}

# Findings a product file is expected to cover (no-tls is about the target, not the config).
# Findings every WSO2 product and python must have a fix for (tested). Production-
# setup ids are required only of products that measure them (prod_coverage_gaps).
ACTIONABLE = FINDING_IDS - {"no-tls"} - PROD_FINDING_IDS
# Finding ids a fix or a prod check may name: the production-setup ones too.
KNOWN_FINDING_IDS = FINDING_IDS | PROD_FINDING_IDS

# The sections of the vendors' production security guidelines, in report order.
# "runtime" is API Manager's "runtime-level" and Identity Server's "product-level".
PROD_SECTIONS = ("runtime", "os", "network")
PORT_ROLES = ("tls", "plain-http", "internal")   # what a port of a prod-setup profile serves
PATH_ROLES = ("admin", "portal")   # admin: block from the DMZ; portal: framing checked
_SHA256_RE = re.compile(r"^[0-9A-F]{64}$")


class KBError(Exception):
    pass


@dataclass(frozen=True)
class Component:
    id: str
    name: str
    ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class ProductFix:
    id: str
    findings: tuple[str, ...]
    title: str
    source: str
    product_id: str
    product_name: str
    component: str | None = None
    file: str = ""
    steps: str = ""
    snippet: str = ""
    lang: str = ""
    notes: str = ""
    applies_to: str = ""
    inherited: bool = False  # True when it comes from an `extends` file

    def key(self) -> tuple[str, str]:
        return self.product_id, self.id

    def to_dict(self) -> dict:
        return {
            "id": self.id, "product": self.product_id, "title": self.title,
            "component": self.component, "applies_to": self.applies_to or None,
            "file": self.file or None, "steps": self.steps or None,
            "snippet": self.snippet or None, "lang": self.lang or None,
            "notes": self.notes or None, "source": self.source,
            "findings": list(self.findings), "inherited": self.inherited,
        }


@dataclass(frozen=True)
class ProdPort:
    """A port of the product's default layout, before any port offset."""
    port: int
    role: str          # one of PORT_ROLES
    name: str
    source: str
    severity: str = "red"   # plain-http ports: how bad it is that the port answers
    notes: str = ""


@dataclass(frozen=True)
class ProdPath:
    """A URL path the prod-setup test requests with an unauthenticated GET."""
    path: str
    roles: tuple[str, ...]   # PATH_ROLES: admin (block from the DMZ), portal (framing)
    name: str
    source: str
    notes: str = ""


@dataclass(frozen=True)
class DefaultCert:
    """How to recognise the certificate the product ships with: a self-signed
    certificate whose subject has all of `subject`, or one of the known fingerprints."""
    subject: tuple[tuple[str, str], ...]   # (attribute, value) pairs, e.g. ("O", "WSO2")
    sha256: tuple[str, ...]                # uppercase hex, no separators
    source: str
    notes: str = ""


@dataclass(frozen=True)
class CredentialsProbe:
    """The one read-only request that tests the product's published default
    credentials, sent only when the user opts in."""
    path: str
    username: str
    password: str
    source: str
    notes: str = ""


@dataclass
class ProdSetup:
    """A file's [prod_setup] table. Unset scalars are None so that a file can extend
    another and change only some values (see KnowledgeBase.prod_profile)."""
    guidelines: list[str] = field(default_factory=list)
    base_port: int | None = None
    frame_ancestors_none_breaks: bool | None = None
    ports: list[ProdPort] = field(default_factory=list)
    paths: list[ProdPath] = field(default_factory=list)
    default_cert: DefaultCert | None = None
    credentials_probe: CredentialsProbe | None = None
    config_rules: str | None = None   # the deployment.toml rule set (configreview.RULE_SETS)


@dataclass
class ProdProfile:
    """The effective prod-setup profile of a product: its [prod_setup] merged with
    those of everything it extends, the product's own values winning."""
    guidelines: list[str]
    base_port: int
    frame_ancestors_none_breaks: bool
    ports: list[ProdPort]
    paths: list[ProdPath]
    default_certs: list[DefaultCert]   # one per file that describes its shipped certificate
    credentials_probe: CredentialsProbe | None
    config_rules: str | None = None   # None: no offline review of deployment.toml

    def ports_with(self, role: str) -> list[ProdPort]:
        return [p for p in self.ports if p.role == role]

    def paths_with(self, role: str) -> list[ProdPath]:
        return [p for p in self.paths if role in p.roles]


@dataclass(frozen=True)
class ProdCheck:
    """One guideline of a vendor's production checklist. The completion report counts
    against the list of these. Its id is a contract: attestation files refer to it."""
    id: str
    section: str                         # one of PROD_SECTIONS
    title: str
    source: str
    product_id: str
    verified_by: tuple[str, ...] = ()    # finding ids that measure it
    component: str | None = None         # only a scan of this component verifies it
    manual: str = ""                     # what no tool can see; empty: fully automated
    vm: str = ""                         # read-only command for the user, on a VM
    k8s: str = ""                        # the same on Kubernetes
    applies_if: str = ""                 # set: may be attested not applicable
    notes: str = ""
    disabled: bool = False               # drops the check of that id inherited from a parent
    # The keys the file set (an entry overriding an inherited check sets only some)
    fields: frozenset[str] = frozenset()

    @property
    def automated(self) -> bool:
        return bool(self.verified_by)


@dataclass
class Product:
    id: str
    name: str
    path: Path
    kind: str = "product"  # or "stack": shared settings other files extend
    versions: str = ""
    description: str = ""
    reviewed: str = ""
    docs: list[str] = field(default_factory=list)
    extends: list[str] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    fixes: list[ProductFix] = field(default_factory=list)
    prod_setup: ProdSetup | None = None
    prod_checks: list[ProdCheck] = field(default_factory=list)
    overrides: list[Path] = field(default_factory=list)  # files this one replaced

    def component(self, cid: str) -> Component | None:
        return next((c for c in self.components if c.id == cid), None)


@dataclass
class Selection:
    product: Product
    components: list[Component]  # empty when the product defines none
    note: str = ""

    @property
    def label(self) -> str:
        if len(self.components) == 1:
            return f"{self.product.name}: {self.components[0].name}"
        return self.product.name


# --- loading -------------------------------------------------------------------


def search_path(extra: Sequence[str | Path] = ()) -> list[Path]:
    config_home = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    dirs: list[Path] = [BUILTIN_DIR, config_home / "tlsscan" / "kb"]
    dirs += [Path(p) for p in os.environ.get(ENV_VAR, "").split(os.pathsep) if p]
    dirs += [Path(p) for p in extra]
    return dirs


def _str(v) -> bool:
    return isinstance(v, str) and v.strip() != ""


def _parse_file(path: Path, errors: list[str]) -> Product | None:
    def err(where: str, msg: str) -> None:
        errors.append(f"{path}: {where}: {msg}" if where else f"{path}: {msg}")

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as e:
        err("", f"cannot parse: {e}")
        return None

    for key in set(data) - _TOP_KEYS:
        err("", f"unknown top-level key '{key}'")

    meta = data.get("product")
    if not isinstance(meta, dict):
        err("", "missing [product] table")
        return None
    for key in set(meta) - _PRODUCT_KEYS:
        err("[product]", f"unknown key '{key}'")
    pid, name = meta.get("id"), meta.get("name")
    if not (_str(pid) and _ID_RE.match(pid)):
        err("[product]", "'id' must be lowercase letters, digits, '.' or '-'")
        return None
    if not _str(name):
        err("[product]", "'name' is required")
        name = pid
    kind = meta.get("kind", "product")
    if kind not in ("product", "stack"):
        err("[product]", "'kind' must be \"product\" or \"stack\"")
    extends = meta.get("extends", [])
    if not (isinstance(extends, list) and all(_str(e) for e in extends)):
        err("[product]", "'extends' must be a list of product ids")
        extends = []
    docs = meta.get("docs", [])
    if not (isinstance(docs, list) and all(_str(d) for d in docs)):
        err("[product]", "'docs' must be a list of URLs")
        docs = []

    product = Product(id=pid, name=name, path=path, kind=kind,
                      versions=str(meta.get("versions", "")),
                      description=str(meta.get("description", "")),
                      reviewed=str(meta.get("reviewed", "")), docs=docs, extends=extends)

    for i, c in enumerate(data.get("components", [])):
        where = f"components[{i}]"
        if not isinstance(c, dict):
            err(where, "must be a table")
            continue
        for key in set(c) - _COMPONENT_KEYS:
            err(where, f"unknown key '{key}'")
        if not (_str(c.get("id")) and _ID_RE.match(c["id"])) or not _str(c.get("name")):
            err(where, "'id' and 'name' are required")
            continue
        ports = c.get("ports", [])
        if not (isinstance(ports, list) and all(isinstance(p, int) and 0 < p < 65536 for p in ports)):
            err(where, "'ports' must be a list of port numbers")
            ports = []
        if product.component(c["id"]):
            err(where, f"duplicate component id '{c['id']}'")
            continue
        product.components.append(Component(c["id"], c["name"], tuple(ports)))

    seen: set[str] = set()
    for i, f in enumerate(data.get("fixes", [])):
        where = f"fixes[{i}]"
        if not isinstance(f, dict):
            err(where, "must be a table")
            continue
        if _str(f.get("id")):
            where += f" ({f['id']})"
        for key in set(f) - _FIX_KEYS:
            err(where, f"unknown key '{key}'")
        ok = True
        for key in ("id", "title", "source"):
            if not _str(f.get(key)):
                err(where, f"'{key}' is required")
                ok = False
        fids = f.get("findings")
        if not (isinstance(fids, list) and fids and all(isinstance(x, str) for x in fids)):
            err(where, "'findings' must be a non-empty list of finding ids")
            ok = False
        else:
            for x in fids:
                if x not in KNOWN_FINDING_IDS:
                    err(where, _unknown_finding(x))
                    ok = False
        if _str(f.get("source")) and not f["source"].startswith(("https://", "http://")):
            err(where, "'source' must be a URL to the documentation the fix comes from")
            ok = False
        if not (_str(f.get("snippet")) or _str(f.get("steps"))):
            err(where, "give at least one of 'steps' or 'snippet'")
            ok = False
        comp = f.get("component")
        if comp is not None and not product.component(comp):
            err(where, f"component '{comp}' is not defined in [[components]]")
            ok = False
        for key in ("file", "steps", "snippet", "lang", "notes", "applies_to"):
            if key in f and not isinstance(f[key], str):
                err(where, f"'{key}' must be a string")
                ok = False
        if not ok:
            continue
        if f["id"] in seen:
            err(where, "duplicate fix id")
            continue
        seen.add(f["id"])
        product.fixes.append(ProductFix(
            id=f["id"], findings=tuple(fids), title=f["title"].strip(), source=f["source"],
            product_id=pid, product_name=name, component=comp,
            file=f.get("file", ""), steps=f.get("steps", "").strip(),
            snippet=f.get("snippet", "").strip("\n"), lang=f.get("lang", ""),
            notes=f.get("notes", "").strip(), applies_to=f.get("applies_to", "").strip(),
        ))

    if "prod_setup" in data:
        product.prod_setup = _parse_prod_setup(data["prod_setup"], err)
    product.prod_checks = _parse_prod_checks(data.get("prod_checks", []), product, err)
    return product


def _unknown_finding(fid: str) -> str:
    hint = difflib.get_close_matches(fid, KNOWN_FINDING_IDS, n=1)
    return f"unknown finding id '{fid}'" + (f" (did you mean '{hint[0]}'?)" if hint else "")


def _url(v) -> bool:
    return _str(v) and v.startswith(("https://", "http://"))


def _port(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 < v < 65536


def _request_path(v) -> bool:
    """A fixed path for a GET: absolute, no query string or fragment (tlsscan sends no
    parameters), printable ASCII without spaces."""
    return (_str(v) and v.startswith("/") and not any(c in v for c in "?#")
            and v.isascii() and v.isprintable() and " " not in v)


def _tables(v, where: str, err) -> list[tuple[int, dict]]:
    if not isinstance(v, list):
        err(where, "must be an array of tables")
        return []
    out = []
    for i, t in enumerate(v):
        if isinstance(t, dict):
            out.append((i, t))
        else:
            err(f"{where}[{i}]", "must be a table")
    return out


def _optional_strings(t: dict, keys: Iterable[str], where: str, err) -> bool:
    ok = True
    for key in keys:
        if key in t and not isinstance(t[key], str):
            err(where, f"'{key}' must be a string")
            ok = False
    return ok


def _parse_prod_setup(raw, err) -> ProdSetup | None:
    where = "[prod_setup]"
    if not isinstance(raw, dict):
        err(where, "must be a table")
        return None
    for key in set(raw) - _PROD_SETUP_KEYS:
        err(where, f"unknown key '{key}'")
    out = ProdSetup()
    guidelines = raw.get("guidelines", [])
    if isinstance(guidelines, list) and all(_url(u) for u in guidelines):
        out.guidelines = list(guidelines)
    else:
        err(where, "'guidelines' must be a list of URLs of the vendor's production guidelines")
    if "base_port" in raw:
        if _port(raw["base_port"]):
            out.base_port = raw["base_port"]
        else:
            err(where, "'base_port' must be a port number")
    if "config_rules" in raw:
        if raw["config_rules"] in CONFIG_RULE_SETS:
            out.config_rules = raw["config_rules"]
        else:
            err(where, f"'config_rules' must be one of {', '.join(sorted(CONFIG_RULE_SETS))}")
    if "frame_ancestors_none_breaks" in raw:
        if isinstance(raw["frame_ancestors_none_breaks"], bool):
            out.frame_ancestors_none_breaks = raw["frame_ancestors_none_breaks"]
        else:
            err(where, "'frame_ancestors_none_breaks' must be true or false")

    for i, t in _tables(raw.get("ports", []), "prod_setup.ports", err):
        w = f"prod_setup.ports[{i}]"
        for key in set(t) - _PROD_PORT_KEYS:
            err(w, f"unknown key '{key}'")
        ok = _optional_strings(t, ("name", "source", "notes", "severity"), w, err)
        if not _port(t.get("port")):
            err(w, "'port' must be a port number")
            ok = False
        if t.get("role") not in PORT_ROLES:
            err(w, f"'role' must be one of {', '.join(PORT_ROLES)}")
            ok = False
        if not _str(t.get("name")):
            err(w, "'name' is required")
            ok = False
        if not _url(t.get("source")):
            err(w, "'source' must be a URL to the documentation that lists the port")
            ok = False
        severity = t.get("severity", "red")
        if severity not in ("red", "orange"):
            err(w, "'severity' must be \"red\" or \"orange\"")
            ok = False
        if ok and any(p.port == t["port"] for p in out.ports):
            err(w, f"duplicate port {t['port']}")
            ok = False
        if ok:
            out.ports.append(ProdPort(t["port"], t["role"], t["name"].strip(), t["source"],
                                      severity, t.get("notes", "").strip()))

    for i, t in _tables(raw.get("paths", []), "prod_setup.paths", err):
        w = f"prod_setup.paths[{i}]"
        for key in set(t) - _PROD_PATH_KEYS:
            err(w, f"unknown key '{key}'")
        ok = _optional_strings(t, ("name", "source", "notes"), w, err)
        if not _request_path(t.get("path")):
            err(w, "'path' must start with '/' and have no query string, fragment or spaces")
            ok = False
        roles = t.get("roles")
        if not (isinstance(roles, list) and roles and set(roles) <= set(PATH_ROLES)
                and len(set(roles)) == len(roles)):
            err(w, f"'roles' must be a list of one or more of {', '.join(PATH_ROLES)}")
            ok = False
        if not _str(t.get("name")):
            err(w, "'name' is required")
            ok = False
        if not _url(t.get("source")):
            err(w, "'source' must be a URL to the documentation the path comes from")
            ok = False
        if ok and any(p.path == t["path"] for p in out.paths):
            err(w, f"duplicate path {t['path']}")
            ok = False
        if ok:
            out.paths.append(ProdPath(t["path"], tuple(roles), t["name"].strip(), t["source"],
                                      t.get("notes", "").strip()))

    if "default_cert" in raw:
        out.default_cert = _parse_default_cert(raw["default_cert"], err)
    if "credentials_probe" in raw:
        out.credentials_probe = _parse_credentials_probe(raw["credentials_probe"], err)
    return out


def _parse_default_cert(t, err) -> DefaultCert | None:
    w = "prod_setup.default_cert"
    if not isinstance(t, dict):
        err(w, "must be a table")
        return None
    for key in set(t) - _DEFAULT_CERT_KEYS:
        err(w, f"unknown key '{key}'")
    ok = _optional_strings(t, ("source", "notes"), w, err)
    subject = t.get("subject", {})
    if not (isinstance(subject, dict) and all(_str(v) for v in subject.values())
            and set(subject) <= set(NAME_ATTRIBUTES)):
        err(w, "'subject' must be a table of name attributes "
               f"({', '.join(NAME_ATTRIBUTES)}) to their values")
        ok = False
    sha256 = t.get("sha256", [])
    fingerprints = []
    if isinstance(sha256, list) and all(isinstance(x, str) for x in sha256):
        fingerprints = [x.replace(":", "").strip().upper() for x in sha256]
    if not all(_SHA256_RE.match(x) for x in fingerprints) or not isinstance(sha256, list):
        err(w, "'sha256' must be a list of SHA-256 fingerprints (64 hex digits, ':' allowed)")
        ok = False
    if ok and not subject and not fingerprints:
        err(w, "give 'subject', 'sha256' or both")
        ok = False
    if not _url(t.get("source")):
        err(w, "'source' must be a URL to the documentation the certificate is described in")
        ok = False
    if not ok:
        return None
    return DefaultCert(tuple(sorted(subject.items())), tuple(fingerprints), t["source"],
                       t.get("notes", "").strip())


def _parse_credentials_probe(t, err) -> CredentialsProbe | None:
    w = "prod_setup.credentials_probe"
    if not isinstance(t, dict):
        err(w, "must be a table")
        return None
    for key in set(t) - _CREDENTIALS_PROBE_KEYS:
        err(w, f"unknown key '{key}'")
    ok = _optional_strings(t, ("notes",), w, err)
    if not _request_path(t.get("path")):
        err(w, "'path' must start with '/' and have no query string, fragment or spaces")
        ok = False
    for key in ("username", "password"):
        # The product's published defaults, sent with HTTP Basic: ':' would split them.
        if not (_str(t.get(key)) and t[key].isprintable() and ":" not in t[key]):
            err(w, f"'{key}' must be the product's published default, without ':'")
            ok = False
    if not _url(t.get("source")):
        err(w, "'source' must be a URL to the documentation of the default credentials")
        ok = False
    if not ok:
        return None
    return CredentialsProbe(t["path"], t["username"], t["password"], t["source"],
                            t.get("notes", "").strip())


def _parse_prod_checks(raw, product: Product, err) -> list[ProdCheck]:
    """The file's [[prod_checks]]. Each key is checked here; whether a check is
    complete is checked on the effective one (_check_prod), because an entry whose id
    a parent file defines overrides only the keys it sets, such as its `source`."""
    if not isinstance(raw, list):
        err("", "'prod_checks' must be an array of tables ([[prod_checks]])")
        return []
    out: list[ProdCheck] = []
    for i, c in _tables(raw, "prod_checks", err):
        where = f"prod_checks[{i}]"
        if _str(c.get("id")):
            where += f" ({c['id']})"
        for key in set(c) - _PROD_CHECK_KEYS:
            err(where, f"unknown key '{key}'")
        cid = c.get("id")
        if not (_str(cid) and _ID_RE.match(cid)):
            err(where, "'id' must be lowercase letters, digits, '.' or '-'")
            continue
        if any(x.id == cid for x in out):
            err(where, "duplicate check id")
            continue
        disabled = c.get("disabled", False)
        if not isinstance(disabled, bool):
            err(where, "'disabled' must be true or false")
            continue
        if disabled:
            if set(c) - {"id", "disabled", "notes"}:
                err(where, "a disabled check takes only 'id' and 'notes': it drops the check "
                           "of that id inherited from a file this one extends")
                continue
            out.append(ProdCheck(cid, "", "", "", product.id, disabled=True,
                                 notes=str(c.get("notes", "")).strip()))
            continue
        ok = _optional_strings(c, ("title", "component", "manual", "vm", "k8s", "applies_if",
                                   "notes"), where, err)
        if "section" in c and c["section"] not in PROD_SECTIONS:
            err(where, f"'section' must be one of {', '.join(PROD_SECTIONS)}")
            ok = False
        if "title" in c and not _str(c["title"]):
            err(where, "'title' must not be empty")
            ok = False
        if "source" in c and not _url(c["source"]):
            err(where, "'source' must be a URL to the guideline the check comes from")
            ok = False
        verified_by = c.get("verified_by", [])
        if not (isinstance(verified_by, list) and all(isinstance(x, str) for x in verified_by)):
            err(where, "'verified_by' must be a list of finding ids")
            ok, verified_by = False, []
        for x in verified_by:
            if x not in KNOWN_FINDING_IDS:
                err(where, _unknown_finding(x))
                ok = False
        if len(set(verified_by)) != len(verified_by):
            err(where, "'verified_by' lists a finding id twice")
            ok = False
        comp = c.get("component")
        if comp is not None and not product.component(comp):
            err(where, f"component '{comp}' is not defined in [[components]]")
            ok = False
        if not ok:
            continue
        text = {k: c[k].strip() for k in ("title", "manual", "vm", "k8s", "applies_if", "notes")
                if k in c}
        out.append(ProdCheck(
            id=cid, section=c.get("section", ""), source=c.get("source", ""),
            product_id=product.id, verified_by=tuple(verified_by), component=comp,
            title=text.get("title", ""), manual=text.get("manual", ""), vm=text.get("vm", ""),
            k8s=text.get("k8s", ""), applies_if=text.get("applies_if", ""),
            notes=text.get("notes", ""), fields=frozenset(set(c) - {"id"}),
        ))
    return out


def _merge_check(base: ProdCheck, over: ProdCheck) -> ProdCheck:
    """`base`, with the keys `over` sets replaced."""
    from dataclasses import replace
    changes = {k: getattr(over, k) for k in over.fields}
    return replace(base, **changes, product_id=over.product_id,
                   fields=base.fields | over.fields)


def check_problems(c: ProdCheck) -> list[str]:
    """What an effective prod check lacks to be usable in a completion report."""
    problems = []
    if c.section not in PROD_SECTIONS:
        problems.append(f"'section' must be one of {', '.join(PROD_SECTIONS)}")
    if not c.title:
        problems.append("'title' is required")
    if not _url(c.source):
        problems.append("'source' must be a URL to the guideline the check comes from")
    if not c.verified_by and not c.manual:
        problems.append("give 'verified_by', 'manual' or both: nothing could complete it")
    if (c.vm or c.k8s) and not c.manual:
        problems.append("'vm' and 'k8s' are commands for the manual part: add 'manual'")
    return problems


class KnowledgeBase:
    def __init__(self, products: dict[str, Product], errors: list[str], dirs: list[Path]):
        self.products = products
        self.errors = errors
        self.dirs = dirs

    @classmethod
    def load(cls, extra_dirs: Sequence[str | Path] = (), *, dirs: Sequence[Path] | None = None
             ) -> KnowledgeBase:
        dirs = list(dirs) if dirs is not None else search_path(extra_dirs)
        products: dict[str, Product] = {}
        errors: list[str] = []
        for d in dirs:
            if not d.is_dir():
                if d in [Path(p) for p in extra_dirs]:
                    errors.append(f"{d}: knowledge-base directory not found")
                continue
            for path in sorted(d.rglob("*.toml")):
                product = _parse_file(path, errors)
                if product is None:
                    continue
                if product.id in products:
                    prev = products[product.id]
                    product.overrides = prev.overrides + [prev.path]
                products[product.id] = product
        kb = cls(products, errors, dirs)
        kb._check_extends()
        kb._check_prod()
        return kb

    def _check_prod(self) -> None:
        """What a single file cannot show: a disabled check must name one it inherits,
        and a product with prod checks needs a complete [prod_setup] somewhere in its
        lineage."""
        for p in self.products.values():
            try:
                lineage = self.lineage(p.id)
            except KBError:
                continue  # reported by _check_extends
            inherited = {c.id for parent in lineage[1:] for c in parent.prod_checks}
            for c in p.prod_checks:
                if c.disabled and c.id not in inherited:
                    self.errors.append(f"{p.path}: prod_checks ({c.id}): disables a check "
                                       "that no file it extends defines")
            own = {c.id for c in p.prod_checks}
            for c in self.prod_checks(p.id):
                if c.id in own:  # an inherited check's problems are its own file's
                    for problem in check_problems(c):
                        self.errors.append(f"{p.path}: prod_checks ({c.id}): {problem}")
            if p.kind != "product" or not self.prod_checks(p.id):
                continue
            if not any(x.prod_setup for x in lineage):
                self.errors.append(f"{p.path}: has prod checks but no [prod_setup], "
                                   "here or in a file it extends")
                continue
            if not any(x.prod_setup and x.prod_setup.base_port for x in lineage):
                self.errors.append(f"{p.path}: [prod_setup] needs 'base_port' (the default "
                                   "HTTPS port, from which a port offset is worked out), here "
                                   "or in a file it extends")
            profile = self.prod_profile(p.id)
            if profile is not None and not profile.ports_with("tls"):
                self.errors.append(f"{p.path}: [prod_setup] lists no port with role \"tls\"")

    def _check_extends(self) -> None:
        for p in self.products.values():
            for parent in p.extends:
                if parent not in self.products:
                    self.errors.append(f"{p.path}: [product]: extends unknown product '{parent}'")
            try:
                self.lineage(p.id)
            except KBError as e:
                self.errors.append(f"{p.path}: [product]: {e}")

    def lineage(self, pid: str, _stack: tuple[str, ...] = ()) -> list[Product]:
        """The product followed by everything it extends, depth first, no repeats."""
        if pid in _stack:
            raise KBError("extends cycle: " + " -> ".join(_stack + (pid,)))
        product = self.products.get(pid)
        if product is None:
            return []
        out = [product]
        for parent in product.extends:
            for p in self.lineage(parent, _stack + (pid,)):
                if p not in out:
                    out.append(p)
        return out

    def coverage_gaps(self, pid: str) -> set[str]:
        """Actionable finding ids with no fix in the product or anything it extends."""
        return ACTIONABLE - self._covered(pid)

    def prod_coverage_gaps(self, pid: str) -> set[str]:
        """Production-setup finding ids that the product's prod checks rely on but that
        no fix in the product, or anything it extends, resolves."""
        used = {fid for c in self.prod_checks(pid) for fid in c.verified_by}
        return (used & PROD_FINDING_IDS) - self._covered(pid)

    def _covered(self, pid: str) -> set[str]:
        return {fid for p in self.lineage(pid) for fx in p.fixes for fid in fx.findings}

    # --- production setup ------------------------------------------------------

    def prod_checks(self, pid: str) -> list[ProdCheck]:
        """The product's production checklist: the checks of everything it extends,
        then its own. A check with an inherited id replaces that one in place; a
        disabled one removes it. Ordered by section, then by file order."""
        checks: dict[str, ProdCheck] = {}
        for p in reversed(self.lineage(pid)):
            for c in p.prod_checks:
                if c.disabled:
                    checks.pop(c.id, None)
                elif c.id in checks:  # an existing key keeps its position
                    checks[c.id] = _merge_check(checks[c.id], c)
                else:
                    checks[c.id] = c
        order = {s: i for i, s in enumerate(PROD_SECTIONS)}
        return sorted(checks.values(), key=lambda c: order.get(c.section, len(order)))

    def prod_profile(self, pid: str) -> ProdProfile | None:
        """The product's [prod_setup] merged with those of the files it extends, the
        product's own values winning: ports by number, paths by path, scalars when set.
        None when no file in the lineage has a [prod_setup] with a base_port."""
        layers = [p.prod_setup for p in reversed(self.lineage(pid)) if p.prod_setup]
        guidelines: list[str] = []
        base_port: int | None = None
        none_breaks = False
        ports: dict[int, ProdPort] = {}
        paths: dict[str, ProdPath] = {}
        certs: list[DefaultCert] = []
        probe: CredentialsProbe | None = None
        rules: str | None = None
        for s in layers:
            guidelines += [g for g in s.guidelines if g not in guidelines]
            base_port = s.base_port if s.base_port is not None else base_port
            if s.frame_ancestors_none_breaks is not None:
                none_breaks = s.frame_ancestors_none_breaks
            ports.update((p.port, p) for p in s.ports)
            paths.update((p.path, p) for p in s.paths)
            if s.default_cert:
                certs.append(s.default_cert)
            probe = s.credentials_probe or probe
            rules = s.config_rules or rules
        if base_port is None:
            return None
        return ProdProfile(guidelines, base_port, none_breaks, sorted(ports.values(),
                           key=lambda p: p.port), list(paths.values()), certs, probe,
                           rules)

    # --- selection --------------------------------------------------------------

    def select(self, arg: str, port: int) -> Selection:
        pid, _, cid = arg.partition(":")
        product = self.products.get(pid)
        if product is None:
            hint = difflib.get_close_matches(pid, self.products, n=3)
            msg = f"unknown product '{pid}'"
            if hint:
                msg += f"; did you mean {', '.join(hint)}?"
            raise KBError(msg + " (see --list-products)")
        if cid:
            comp = product.component(cid)
            if comp is None:
                ids = ", ".join(c.id for c in product.components) or "none defined"
                hint = difflib.get_close_matches(cid, [c.id for c in product.components], n=1)
                guess = f"; did you mean {pid}:{hint[0]}?" if hint else ""
                raise KBError(f"{pid} has no component '{cid}'{guess} (components: {ids})")
            return Selection(product, [comp])
        if not product.components:
            return Selection(product, [])
        by_port = [c for c in product.components if port in c.ports]
        if len(by_port) == 1:
            return Selection(product, by_port,
                             f"component picked from port {port}; override with "
                             f"--product {pid}:<component>")
        return Selection(product, list(product.components),
                         f"port {port} does not identify a single component, so fixes for "
                         f"all components are shown; pick one with --product {pid}:<component>")

    def fixes_for(self, sel: Selection, finding_id: str) -> list[ProductFix]:
        chosen = {c.id for c in sel.components}
        own: list[ProductFix] = []
        inherited: list[ProductFix] = []
        for i, product in enumerate(self.lineage(sel.product.id)):
            for fx in product.fixes:
                if finding_id not in fx.findings:
                    continue
                if fx.component and i == 0 and chosen and fx.component not in chosen:
                    continue
                if i == 0:
                    own.append(fx)
                else:
                    inherited.append(_as_inherited(fx))
        return own + inherited


def _as_inherited(fx: ProductFix) -> ProductFix:
    from dataclasses import replace
    return replace(fx, inherited=True)


def annotate(findings: Iterable[Finding], kb: KnowledgeBase, sel: Selection) -> None:
    for f in findings:
        if f.severity != Severity.OK:
            f.product_fixes = kb.fixes_for(sel, f.id)


def unique_fixes(findings: Iterable[Finding]) -> list[tuple[ProductFix, list[Finding]]]:
    """Each distinct fix once, in finding order, with the findings it addresses."""
    order: dict[tuple[str, str], tuple[ProductFix, list[Finding]]] = {}
    for f in findings:
        for fx in f.product_fixes:
            entry = order.setdefault(fx.key(), (fx, []))
            entry[1].append(f)
    return list(order.values())
