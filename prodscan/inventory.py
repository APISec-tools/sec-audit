"""Fleet inventories: one TOML file that describes the deployments ("systems") to
audit in one run (prodscan --inventory). The whole file is checked, and every
problem listed at once, before anything is sent over the network.

The file holds no secrets: prodscan refuses keys that look like one, and fetches no
file itself (no kubectl, ssh or scp). The customer's own job refreshes the copies
of deployment.toml the file points to."""

from __future__ import annotations

import argparse
import os
import re
import tomllib
from urllib.parse import urlsplit
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from tlsscan.cli import TESTS, Tests, check_cafile, close_match, parse_tests, sections_for
from tlsscan.kb import KBError
from tlsscan.scanner import FROM_DEFAULT
from tlsscan.target import Target, TargetError, host_name_error, parse_target

from .findings import PRODSETUP
from .kb import ProdKB
from .run import (
    ALWAYS_SECTIONS,
    DEFAULT_TIMEOUT,
    DEPLOYMENTS,
    INV_DEFAULTS,
    INV_SYSTEM,
    ProdSetup,
    RunError,
    config_age_days,
    load_prod_setup,
)

MAX_FILE_SIZE = 1024 * 1024
DATE = "{date}"
NAME = "{name}"
RUN_FORMAT = "%Y-%m-%dT%H%M%SZ"          # a run directory's name: sortable, no colons
RUN_NAME = re.compile(r"\d{4}-\d\d-\d\dT\d{6}Z")
FORMATS = ("json", "html")
COMPARE = ("previous", "none")
SYSTEM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
REPORT_PATH = re.compile(r"[A-Za-z0-9._/-]+")
# Files every run directory holds besides the reports
RESERVED = {"summary.json", "index.html"}


# Settings of a system that [defaults] may give for all of them
SHARED = {"tests", "cafile", "timeout", "workers", "deployment", "outside",
          "try_default_credentials", "max_config_age_days"}
FLEET = {"report_dir", "formats", "compare", "parallel"}
DEFAULT_KEYS = SHARED | FLEET
SYSTEM_KEYS = SHARED | {"name", "product", "tags", "config", "attest", "report", "targets",
                        "port_offset"}
TARGET_KEYS = {"url", "component", "sni"}
TOP_KEYS = {"defaults", "systems"}
# A key that looks like it holds a secret: refused with its own message
_SECRET_KEY = re.compile(r"pass(word|wd)?|pwd|secret|token|credential|api_?key|private",
                         re.IGNORECASE)


class InventoryError(Exception):
    """The inventory cannot be used. Its message lists every problem, one per line."""

    def __init__(self, path: str, errors: list[str]):
        self.errors = errors
        super().__init__(f"{path}: {len(errors)} problem{'s' if len(errors) > 1 else ''}:\n"
                         + "\n".join(f"  - {e}" for e in errors))


@dataclass
class InvTarget:
    url: str
    target: Target
    component: str | None = None
    sni: str | None = None
    report: str = ""        # report path in the run directory, without the extension


@dataclass
class System:
    name: str
    product: str | None = None   # required; None only while the file is being checked
    tags: list[str] = field(default_factory=list)
    deployment: str | None = None
    targets: list[InvTarget] = field(default_factory=list)
    tests: Tests = field(default_factory=Tests)
    sections: set[str] = field(default_factory=set)
    config: str | None = None
    attest: str | None = None
    outside: bool = False
    try_credentials: bool = False
    port_offset: int | None = None
    cafile: str | None = None
    timeout: float = DEFAULT_TIMEOUT
    workers: int | None = None      # None: not set (the TLS tests use DEFAULT_WORKERS)
    max_config_age_days: int | None = None
    prod: ProdSetup | None = None   # the production-setup inputs, read and checked
    warnings: list[str] = field(default_factory=list)
    # Where each setting came from: the system's table, [defaults], or neither
    sources: dict[str, str] = field(default_factory=dict)

    def source(self, name: str) -> str:
        return self.sources.get(name, FROM_DEFAULT)

    def product_arg(self, target: InvTarget) -> str | None:
        """The --product value for one target."""
        if self.product is None:
            return None
        return f"{self.product}:{target.component}" if target.component else self.product


@dataclass
class Inventory:
    path: str
    report_dir: Path            # contains DATE as its last part
    formats: list[str]
    compare: str
    parallel: int
    systems: list[System]       # every system; only the chosen ones have their files read
    chosen: list[System] = field(default_factory=list)   # --select and --tag's
    compare_from: str = FROM_DEFAULT  # where 'compare' came from

    @property
    def runs_dir(self) -> Path:
        """The directory that holds one directory per run."""
        return self.report_dir.parent

    def run_dir(self, when: datetime) -> Path:
        return self.runs_dir / when.strftime(RUN_FORMAT)

    def select(self, names: list[str] | None = None,
               tags: list[str] | None = None) -> list[System]:
        """The systems named (all if None) that have every tag given."""
        known = {s.name: s for s in self.systems}
        errors = []
        for n in names or []:
            if n not in known:
                hint = close_match(n, known)
                errors.append(f"--select: no system {n!r}"
                              + (f" (did you mean {hint}?)" if hint else ""))
        if errors:
            raise InventoryError(self.path, errors)
        chosen = [s for s in self.systems if names is None or s.name in names]
        chosen = [s for s in chosen if all(t in s.tags for t in tags or [])]
        if not chosen:
            raise InventoryError(self.path, ["no system matches --select/--tag"])
        return chosen


class _Reader:
    """Typed access to one table of the file, recording problems instead of raising."""

    def __init__(self, table: dict, where: str, allowed: set[str], errors: list[str]):
        self.t, self.where, self.errors = table, where, errors
        for key in table:
            if key in allowed:
                continue
            if _SECRET_KEY.search(key):
                self.error(f"{key!r}: an inventory holds no secrets (keep them out of this "
                           "file; prodscan needs none)")
            else:
                hint = close_match(key, allowed)
                self.error(f"unknown key {key!r}" + (f" (did you mean {hint}?)" if hint else ""))

    def error(self, msg: str) -> None:
        self.errors.append(f"{self.where}: {msg}")

    def get(self, key, kind, default=None, what=""):
        if key not in self.t:
            return default
        v = self.t[key]
        ok = isinstance(v, kind) and not (kind in (int, (int, float)) and isinstance(v, bool))
        if not ok:
            self.error(f"{key!r} must be {what or kind.__name__}")
            return default
        return v

    def strings(self, key, default=None):
        v = self.get(key, (list, str), default, "a string or a list of strings")
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        if isinstance(v, list) and not all(isinstance(x, str) for x in v):
            self.error(f"{key!r} must be a list of strings")
            return default
        return v


def _read_file(path: Path) -> dict:
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            raise InventoryError(str(path), ["larger than 1 MiB: not an inventory"])
        with path.open("rb") as f:
            return tomllib.load(f)
    except OSError as e:
        raise InventoryError(str(path), [f"cannot read it: {e.strerror}"]) from e
    except tomllib.TOMLDecodeError as e:
        raise InventoryError(str(path), [f"not valid TOML: {e}"]) from e
    except UnicodeDecodeError as e:
        raise InventoryError(str(path), [f"not UTF-8 text (byte {e.start})"]) from e


def load_inventory(path: str | Path, kb: ProdKB, *, names: list[str] | None = None,
                   tags: list[str] | None = None, today: date | None = None) -> Inventory:
    """Read and check an inventory, and choose the systems to run (`names`, `tags`: see
    Inventory.select; Inventory.chosen). Paths in it are relative to the file. Every
    system is checked, but only the chosen ones have the files they name read
    (configuration copies, attestations, CA bundles): a system left out may name a
    file that does not exist yet. Sends nothing."""
    p = Path(path)
    doc = _read_file(p)
    base = p.parent
    errors: list[str] = []
    _Reader(doc, "top level", TOP_KEYS, errors)
    raw_defaults = doc.get("defaults", {})
    if not isinstance(raw_defaults, dict):
        errors.append("'defaults' must be a table ([defaults])")
        raw_defaults = {}
    d = _Reader(raw_defaults, "[defaults]", DEFAULT_KEYS, errors)

    report_dir = d.get("report_dir", str, "reports/" + DATE, "a string")
    if Path(report_dir).name != DATE or report_dir.count(DATE) != 1:
        d.error(f"'report_dir' must end with /{DATE} (one directory per run, so that no run "
                f"overwrites another), e.g. \"reports/{DATE}\"")
        report_dir = "reports/" + DATE
    formats = d.strings("formats", list(FORMATS))
    for f in formats:
        if f not in FORMATS:
            d.error(f"'formats': unknown format {f!r} (choose from {', '.join(FORMATS)})")
    compare = d.get("compare", str, "previous", "a string")
    if compare not in COMPARE:
        d.error(f"'compare' must be one of {', '.join(COMPARE)}")
    if compare == "previous" and "json" not in formats:
        d.error("'compare = \"previous\"' needs \"json\" in 'formats': runs are compared "
                "through their JSON reports")
    parallel = d.get("parallel", int, 1, "an integer")
    if parallel < 1 or parallel > 32:
        d.error("'parallel' must be between 1 and 32")
        parallel = 1

    raw_systems = doc.get("systems", [])
    if not isinstance(raw_systems, list) or not all(isinstance(s, dict) for s in raw_systems):
        errors.append("'systems' must be an array of tables ([[systems]])")
        raw_systems = []
    if not raw_systems and isinstance(raw_systems, list):
        errors.append("no [[systems]]: nothing to audit")
    def wanted(name: str, system_tags: list[str]) -> bool:  # as Inventory.select picks
        return (names is None or name in names) and all(t in system_tags for t in tags or [])
    systems = [_system(i, raw, raw_defaults, base, kb, errors, today, wanted)
               for i, raw in enumerate(raw_systems)]

    seen: dict[str, str] = {}
    for s in systems:
        if s.name and s.name in seen:
            errors.append(f"system {s.name!r} is defined twice")
        seen.setdefault(s.name, s.name)
    reports: dict[str, str] = {}
    for s in systems:
        for t in s.targets:
            for fmt in formats:
                rel = f"{t.report}.{fmt}"
                key = rel.lower()  # case-insensitive file systems
                if rel in RESERVED:
                    errors.append(f"{s.name}: report {rel} would replace the run's own {rel}")
                elif key in reports and reports[key] != f"{s.name} {t.url}":
                    errors.append(f"{s.name}: report {rel} is also the report of "
                                  f"{reports[key]}: set 'report' or each target's 'component'")
                reports.setdefault(key, f"{s.name} {t.url}")
    if errors:
        raise InventoryError(str(p), errors)
    inv = Inventory(str(p), Path(os.path.normpath(base / report_dir)), formats, compare,
                    parallel, systems)
    inv.chosen = inv.select(names, tags)
    if "compare" in raw_defaults:
        inv.compare_from = INV_DEFAULTS
    return inv


def _system(i: int, raw: dict, defaults: dict, base: Path, kb: ProdKB,
            errors: list[str], today: date | None,
            wanted: Callable[[str, list[str]], bool] = lambda _n, _t: True) -> System:
    """One system, checked. The files it names are read (and its CA bundle checked)
    only if it is `wanted` (its name and tags): one that will not run may name a file
    that does not exist yet."""
    name = raw.get("name") if isinstance(raw.get("name"), str) else ""
    r = _Reader(raw, f"systems[{i}]" + (f" ({name})" if name else ""), SYSTEM_KEYS, errors)
    merged = {**{k: v for k, v in defaults.items() if k in SHARED}, **raw}
    m = _Reader(merged, r.where, SYSTEM_KEYS | SHARED, [])  # its key errors are r's
    m.errors = errors

    s = System(name=name)
    s.sources = {k: INV_SYSTEM if k in raw else INV_DEFAULTS
                 for k in SYSTEM_KEYS | SHARED if k in raw or k in defaults}
    if not name:
        r.error("'name' is required")
    elif not SYSTEM_NAME.fullmatch(name):
        r.error("'name' may hold only letters, digits, '.', '_' and '-' (64 at most), "
                "and must start with a letter or digit")
    s.product = r.get("product", str, None, "a string")
    s.tags = r.strings("tags", []) or []
    read_files = wanted(name, s.tags)
    s.deployment = m.get("deployment", str, None, "a string")
    if s.deployment is not None and s.deployment not in DEPLOYMENTS:
        r.error(f"'deployment' must be one of {', '.join(DEPLOYMENTS)}")
        s.deployment = None
    tests = m.strings("tests", ["all"])
    if "prod-setup" in (tests or []):
        r.error("'tests': prod-setup is not a test to list: the production-setup probes "
                "always run; 'tests' picks the TLS tests")
        tests = [t for t in tests if t != "prod-setup"]
    try:
        s.tests = parse_tests(",".join(tests or ["all"]))
    except argparse.ArgumentTypeError as e:
        r.error(f"'tests': {e}")
        s.tests = parse_tests("all")
    s.sections = sections_for(s.tests) | ALWAYS_SECTIONS
    s.outside = m.get("outside", bool, False, "true or false")
    s.try_credentials = m.get("try_default_credentials", bool, False, "true or false")
    s.port_offset = r.get("port_offset", int, None, "an integer")
    if s.port_offset is not None and not 0 <= s.port_offset < 65535:
        r.error("'port_offset' must be between 0 and 65534")
    s.timeout = float(m.get("timeout", (int, float), DEFAULT_TIMEOUT, "a number"))
    if not 0 < s.timeout <= 120:
        r.error("'timeout' must be more than 0 and at most 120 seconds")
    s.workers = m.get("workers", int, None, "an integer")
    if s.workers is not None and not 1 <= s.workers <= 32:
        r.error("'workers' must be between 1 and 32")
    s.max_config_age_days = m.get("max_config_age_days", int, None, "an integer")
    if s.max_config_age_days is not None and s.max_config_age_days < 0:
        r.error("'max_config_age_days' must not be negative")

    def file(key: str, reader: _Reader) -> str | None:
        v = reader.get(key, str, None, "a path")
        return os.path.normpath(base / v) if v else None

    s.cafile = file("cafile", m)
    if s.cafile and read_files:
        problem = check_cafile(s.cafile)
        if problem:
            r.error(f"'cafile': {problem}")
    s.config, s.attest = file("config", r), file("attest", r)

    product = None
    checklists = kb.checklist_products()
    if s.product is None:
        r.error(f"'product' is required ({', '.join(checklists)})")
    elif s.product not in checklists:
        hint = close_match(s.product, checklists)
        r.error(f"unknown product {s.product!r}: products with a production checklist are "
                f"{', '.join(checklists)}" + (f" (did you mean {hint}?)" if hint else ""))
    else:
        product = kb.products[s.product]
    if product is not None and read_files:
        try:
            s.prod = load_prod_setup(kb, s.product, config=s.config, attest=s.attest,
                                     deployment=s.deployment,
                                     max_age_days=s.max_config_age_days, today=today)
        except RunError as e:
            r.error(str(e).replace("--product ", "product ").replace("--config", "config")
                    .replace("--attest", "attest"))
    if s.prod is not None:
        if s.prod.config is not None:
            age = config_age_days(s.prod.config, today)
            if (s.max_config_age_days is not None and age is not None
                    and age > s.max_config_age_days):
                s.warnings.append(f"the deployment.toml copy is {age} days old (more than "
                                  f"{s.max_config_age_days})")
        if s.prod.attestations is not None:
            s.warnings += s.prod.attestations.notes

    report = r.get("report", str, NAME, "a string")
    rel = report.replace(NAME, s.name or f"system{i}")
    if "{" in rel or not REPORT_PATH.fullmatch(rel) or rel.startswith("/") \
            or any(part in ("", ".", "..") for part in rel.split("/")):
        r.error(f"'report' must be a relative path of letters, digits, '.', '_', '-' and "
                f"'/' (no '..'); {NAME} stands for the system's name")
        rel = s.name or f"system{i}"

    raw_targets = raw.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        r.error("'targets' must list at least one target, e.g. "
                "targets = [{ url = \"https://host:9443\" }]")
        raw_targets = []
    for j, rt in enumerate(raw_targets):
        t = _target(j, rt, r.where, s, kb, product, errors)
        if t is not None:
            s.targets.append(t)
    components = [t.component for t in s.targets]
    for j, t in enumerate(s.targets):
        if len(s.targets) == 1:
            t.report = rel
        elif t.component and components.count(t.component) == 1:
            t.report = f"{rel}-{t.component}"
        else:
            t.report = f"{rel}-{t.component or 'target'}-{j + 1}"
    return s


def _target(j: int, raw, where: str, s: System, kb: ProdKB, product,
            errors: list[str]) -> InvTarget | None:
    where = f"{where} targets[{j}]"
    if isinstance(raw, str):
        raw = {"url": raw}
    if not isinstance(raw, dict):
        errors.append(f"{where}: a target is a URL or a table {{ url = \"…\" }}")
        return None
    r = _Reader(raw, where, TARGET_KEYS, errors)
    url = r.get("url", str, None, "a URL")
    if not url:
        r.error("'url' is required")
        return None
    if "@" in urlsplit(url).netloc:
        # Never quoted: the URL may hold a password, and the URL is shown in reports
        r.error("'url': an inventory holds no secrets: give the URL without a user name "
                "or password (prodscan needs none)")
        return None
    try:
        target = parse_target(url)
    except TargetError as e:
        r.error(str(e))
        return None
    t = InvTarget(url, target, r.get("component", str, None, "a string"),
                  r.get("sni", str, None, "a string"))
    if t.sni:
        problem = host_name_error(t.sni)
        if problem:
            r.error(f"'sni': {problem}")
    if not target.scheme.http:
        r.error(f"{target.scheme.name}:// does not carry HTTP: list the product's https:// "
                "ports")
    if product is not None:
        try:
            kb.select(s.product_arg(t), target.port)
        except KBError as e:
            r.error(str(e))
    return t


def prober_of(s: System, t: InvTarget) -> InvTarget:
    """The target whose scan runs the production-setup probes for t's host: the
    system's first target on that host. They contact the product's ports whatever
    port is scanned, so once per host is enough."""
    return next(x for x in s.targets if x.target.host.lower() == t.target.host.lower())


def sections_of(s: System, t: InvTarget) -> set[str]:
    """The scanner sections planned for one target: no http section where the protocol
    does not carry HTTP (as on the command line), and the production-setup probes only
    on the first target of each host (a fleet run gives them to the next target of
    the host when that one cannot be reached)."""
    sections = set(s.sections)
    if not t.target.scheme.http:
        sections.discard("http")
    if prober_of(s, t) is not t:
        sections.discard(PRODSETUP)
    return sections


TEMPLATE = f'''\
# prodscan inventory: the systems to audit in one run (prodscan --inventory FILE).
# Paths are relative to this file. This file holds no secrets: prodscan needs none,
# and refuses keys that look like one. Check it, and see exactly what a run would
# contact, with: prodscan --inventory FILE --dry-run

[defaults]
# TLS tests for every system (a system's own 'tests' replaces this): {", ".join(TESTS)}
# or all. The production-setup probes always run.
tests = ["all"]
# One directory per run: {DATE} is the UTC time the run started. Earlier runs are kept,
# and each report is compared with the same system's latest earlier report.
report_dir = "reports/{DATE}"
formats = ["json", "html"]          # json is needed to compare with earlier runs
compare = "previous"                # or "none"
parallel = 1                        # systems scanned at the same time
timeout = 5                         # seconds per connection
workers = 4                         # parallel connections to one server
# max_config_age_days = 30          # warn when a deployment.toml copy is older
# cafile = "ca/internal-root.pem"   # PEM bundle of an internal CA
# deployment = "vm"                 # vm | k8s: the commands the to-do list shows

[[systems]]
name = "apim-prod"                  # unique; names the reports; --select picks by it
product = "wso2-apim"               # prodscan --list-products
deployment = "k8s"
tags = ["prod"]                     # --tag picks by them
# A copy of the product's deployment.toml, refreshed by your own job (prodscan
# fetches nothing), and your answers for the manual checks and the risks you
# accept, for every target of the system (--attest-template):
# config = "copies/apim-prod/deployment.toml"
# attest = "attest/apim-prod.toml"
# outside = true                    # this run is made from outside the DMZ
# port_offset = 0                   # the [server] offset, if no config copy says
# try_default_credentials = false   # ONE request with the published default password
# report = "{NAME}"                   # report path in the run directory
targets = [
  {{ url = "https://apim.example.com:9443", component = "management" }},
  {{ url = "https://apim.example.com:8243", component = "gateway" }},
]

[[systems]]
name = "is-staging"
product = "wso2-is"
tests = ["certs"]                   # only the certificate checks, with the probes
targets = ["https://is-staging.example.com:9443"]
'''
