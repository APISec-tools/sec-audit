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
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .findings import FINDING_IDS, Finding, Severity

BUILTIN_DIR = Path(__file__).parent / "kb"
ENV_VAR = "TLSSCAN_KB"

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*$")
_PRODUCT_KEYS = {"id", "name", "versions", "extends", "reviewed", "docs", "kind", "description"}
_COMPONENT_KEYS = {"id", "name", "ports"}
_FIX_KEYS = {"id", "findings", "title", "source", "component", "file", "steps",
             "snippet", "lang", "notes", "applies_to"}

# Findings a product file is expected to cover (no-tls is about the target, not the config).
ACTIONABLE = FINDING_IDS - {"no-tls"}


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
    more_sources: tuple[str, ...] = ()  # when `source` is a list: the links after the first

    def key(self) -> tuple[str, str]:
        return self.product_id, self.id

    @property
    def sources(self) -> tuple[str, ...]:
        """Every link the fix comes from, `source` first."""
        return (self.source, *self.more_sources)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "product": self.product_id, "title": self.title,
            "component": self.component, "applies_to": self.applies_to or None,
            "file": self.file or None, "steps": self.steps or None,
            "snippet": self.snippet or None, "lang": self.lang or None,
            "notes": self.notes or None, "source": self.source, "sources": list(self.sources),
            "findings": list(self.findings), "inherited": self.inherited,
        }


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

    for key in set(data) - {"product", "components", "fixes"}:
        err("", f"unknown top-level key '{key}'" + (
            " (production-setup tables belong in prodscan's knowledge base)"
            if key in ("prod_setup", "prod_checks") else ""))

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
    if not (isinstance(docs, list)
            and all(_str(d) and d.startswith(("https://", "http://")) for d in docs)):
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

    product.fixes = parse_fixes(data.get("fixes", []), product, err)
    return product



def parse_fixes(raw, product: Product, err: Callable[[str, str], None],
                known_ids: Iterable[str] = FINDING_IDS) -> list[ProductFix]:
    """The [[fixes]] of a file about `product`. Problems go to `err(where, message)`.
    A fix may name only the finding ids in `known_ids`: tlsscan's by default; a tool
    built on tlsscan passes its own, and adds the result with KnowledgeBase.add_fixes."""
    known_ids = frozenset(known_ids)
    seen: set[str] = set()
    out: list[ProductFix] = []
    if not isinstance(raw, list):
        err("", "'fixes' must be an array of tables ([[fixes]])")
        return out
    for i, f in enumerate(raw):
        where = f"fixes[{i}]"
        if not isinstance(f, dict):
            err(where, "must be a table")
            continue
        if _str(f.get("id")):
            where += f" ({f['id']})"
        for key in set(f) - _FIX_KEYS:
            err(where, f"unknown key '{key}'")
        ok = True
        for key in ("id", "title"):
            if not _str(f.get(key)):
                err(where, f"'{key}' is required")
                ok = False
        # One link, or a list when the fix holds for several releases that each have
        # their own page (the first is the main one)
        sources = f.get("source")
        if _str(sources):
            sources = [sources]
        if not (isinstance(sources, list) and sources and all(_str(x) for x in sources)):
            err(where, "'source' is required: a URL, or a list of URLs")
            ok = False
        elif not all(x.startswith(("https://", "http://")) for x in sources):
            err(where, "'source' must be a URL to the documentation the fix comes from")
            ok = False
        fids = f.get("findings")
        if not (isinstance(fids, list) and fids and all(isinstance(x, str) for x in fids)):
            err(where, "'findings' must be a non-empty list of finding ids")
            ok = False
        else:
            for x in fids:
                if x not in known_ids:
                    hint = difflib.get_close_matches(x, known_ids, n=1)
                    err(where, f"unknown finding id '{x}'"
                        + (f" (did you mean '{hint[0]}'?)" if hint else ""))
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
        out.append(ProductFix(
            id=f["id"], findings=tuple(fids), title=f["title"].strip(), source=sources[0],
            product_id=product.id, product_name=product.name, component=comp,
            file=f.get("file", ""), steps=f.get("steps", "").strip(),
            snippet=f.get("snippet", "").strip("\n"), lang=f.get("lang", ""),
            notes=f.get("notes", "").strip(), applies_to=f.get("applies_to", "").strip(),
            more_sources=tuple(sources[1:]),
        ))
    return out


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
        return kb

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

    def add_fixes(self, pid: str, fixes: Iterable[ProductFix]) -> None:
        """Add fixes from a tool built on tlsscan (parsed with parse_fixes) to product
        `pid`, so that annotate() and the reports' fix numbering include them. A fix
        id the product already has is a KBError."""
        product = self.products.get(pid)
        if product is None:
            raise KBError(f"unknown product '{pid}'")
        have = {fx.id for fx in product.fixes}
        for fx in fixes:
            if fx.id in have:
                raise KBError(f"{pid}: fix id '{fx.id}' is already defined")
            have.add(fx.id)
            product.fixes.append(fx)

    def coverage_gaps(self, pid: str) -> set[str]:
        """Actionable finding ids with no fix in the product or anything it extends."""
        covered = {fid for p in self.lineage(pid) for fx in p.fixes for fid in fx.findings}
        return ACTIONABLE - covered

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
