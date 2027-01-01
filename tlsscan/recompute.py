"""Recomputing a report from an earlier --json report (--from), without testing again:
the findings stay as they were measured then, and only what is decided now changes,
from the attest file (accepted risks; prodscan's checklist answers) and the
knowledge base (the fixes). Nothing is sent.

A recomputed result carries its source (ScanResult.recomputed): evaluate() and
unknowns() return what the earlier report measured instead of running the rules,
and every report says, first, that no test ran. The raw details (protocols, cipher
suites, certificates, probes) are not rebuilt: the report links to the earlier one.

The earlier report is a file the user passes in, which may have been edited by hand:
every value of it that a report or an error shows is cleaned like server text, and
anything malformed is refused (RecomputeError: exit 3)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from .compare import ReportFileError, read_json_report
from .constants import VERSION_NAMES
from .findings import Finding, NotApplicable, Severity, Unknown
from .scanner import RunOption, ScanResult
from .text import clean_server_text

# How much of a finding's text is kept (the rules write well under these)
MAX_TITLE, MAX_DETAIL, MAX_LINE = 300, 4000, 1000
_SEVERITY = {s.colour: s for s in Severity}
_VERSIONS = {name: v for v, name in VERSION_NAMES.items()}


class RecomputeError(Exception):
    """The earlier report cannot be recomputed (a usage error: exit 3)."""


@dataclass
class Recomputed:
    """Where a recomputed result comes from."""
    path: str                       # the earlier --json report, as given (cleaned)
    sha256: str                     # of its bytes, so that it can be told apart
    tool: str                       # what scanned: "prodscan 0.1.0" (cleaned)
    at: datetime                    # when it was recomputed
    findings: list[Finding] = field(default_factory=list)   # as measured then
    unknowns: list[Unknown] = field(default_factory=list)
    not_applicable: list[NotApplicable] = field(default_factory=list)
    checks: frozenset[str] = frozenset()                     # ids the scan could raise
    html: Path | None = None        # the earlier HTML report beside it, if there is one
    data: dict = field(default_factory=dict)                 # the report, for extensions

    def to_dict(self) -> dict:
        return {"from": self.path, "sha256": self.sha256, "tool": self.tool,
                "at": self.at.isoformat(), "html": str(self.html) if self.html else None}

    def age_days(self, started: datetime) -> int:
        return (self.at - started).days


def _text(value: object, limit: int) -> str:
    return clean_server_text(value, limit) if isinstance(value, str) else ""


def _when(value: object, what: str) -> datetime:
    try:
        when = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        when = None
    if when is None:
        raise RecomputeError(f"its '{what}' is not a date and time")
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def read_report(path: str | Path) -> tuple[dict, str]:
    """The earlier report's JSON and the SHA-256 of its bytes."""
    try:
        data, raw = read_json_report(path)
    except ReportFileError as e:
        raise RecomputeError(str(e)) from e
    return data, hashlib.sha256(raw).hexdigest()


def load_report(path: str | Path, tool: str, known_ids: Iterable[str]) -> ScanResult:
    """A result rebuilt from an earlier --json report of `tool`, carrying its findings
    and unknowns (ScanResult.recomputed). `known_ids`: the finding ids this tool knows;
    a report with others was not written by it, or was edited."""
    data, digest = read_report(path)
    shown = clean_server_text(str(path))
    try:
        return _rebuild(data, digest, shown, Path(path), tool, frozenset(known_ids))
    except RecomputeError as e:
        raise RecomputeError(f"{shown}: {e}") from e


def _rebuild(data: dict, digest: str, shown: str, path: Path, tool: str,
             known: frozenset[str]) -> ScanResult:
    made_by = data.get("tool") or {}
    name = made_by.get("name") if isinstance(made_by, dict) else None
    if name != tool:
        raise RecomputeError(f"it is a report of {_text(name, 40) or 'another tool'}, not of "
                             f"{tool}: recompute it with that tool")
    target = data.get("target")
    if not isinstance(target, dict):
        raise RecomputeError("it has no 'target'")
    port = target.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise RecomputeError("its target has no port")
    sections = data.get("sections")
    if not isinstance(sections, list) or not all(isinstance(s, str) for s in sections):
        raise RecomputeError("its 'sections' is not a list of names")
    started = _when(data.get("started"), "started")
    finished = _when(data["finished"], "finished") if data.get("finished") else None
    r = ScanResult(host=_text(target.get("host"), 255), port=port,
                   ip=_text(target.get("ip"), 64), sni=_text(target.get("sni"), 255) or None,
                   sections={clean_server_text(s, 40) for s in sections}, started=started,
                   finished=finished, scheme=_text(target.get("scheme"), 20))
    options = data.get("options")
    if isinstance(options, list):  # absent from reports made before it was recorded
        r.options = [RunOption(*(clean_server_text(o[k], MAX_TITLE)
                                 for k in ("name", "value", "source")))
                     for o in options if isinstance(o, dict)
                     and all(isinstance(o.get(k), str) for k in ("name", "value", "source"))]
    notes = data.get("notes")
    if isinstance(notes, list):
        r.notes = [clean_server_text(n, MAX_LINE) for n in notes if isinstance(n, str)]
    protocols = data.get("protocols") or {}
    if isinstance(protocols, dict):
        r.protocols = {_VERSIONS[k]: v for k, v in protocols.items()
                       if k in _VERSIONS and isinstance(v, bool)}

    findings = []
    for i, f in enumerate(data["findings"]):
        if not isinstance(f, dict) or not isinstance(f.get("id"), str):
            raise RecomputeError(f"finding {i + 1} has no id")
        fid = f["id"]
        if fid not in known:
            raise RecomputeError(f"finding {clean_server_text(fid, 80)} is not one {tool} "
                                 "knows")
        if f.get("severity") not in _SEVERITY or not isinstance(f.get("title"), str):
            raise RecomputeError(f"finding {fid} has no severity or title")
        evidence = f.get("evidence") or []
        if not isinstance(evidence, list):
            raise RecomputeError(f"finding {fid}: 'evidence' is not a list")
        findings.append(Finding(fid, _SEVERITY[f["severity"]], _text(f["title"], MAX_TITLE),
                                _text(f.get("detail"), MAX_DETAIL),
                                [_text(x, MAX_LINE) for x in evidence if isinstance(x, str)],
                                _text(f.get("fix"), MAX_DETAIL)))
    if len({f.id for f in findings}) != len(findings):
        raise RecomputeError("a finding id appears twice")
    unknowns = [Unknown(_text(u.get("id"), 80), _text(u.get("title"), MAX_TITLE),
                        _text(u.get("detail"), MAX_DETAIL))
                for u in data.get("unknown") or [] if isinstance(u, dict)]
    raw_na = data.get("not_applicable")  # absent from reports made before it existed
    not_applicable = [NotApplicable(_text(n["id"], 80), _text(n.get("title"), MAX_TITLE),
                                    _text(n.get("detail"), MAX_DETAIL))
                      for n in (raw_na if isinstance(raw_na, list) else [])
                      if isinstance(n, dict) and n.get("id") in known
                      and n.get("id") not in {f.id for f in findings}]
    checks = data.get("checks")
    html = path.with_suffix(".html")
    r.recomputed = Recomputed(
        path=shown, sha256=digest,
        tool=" ".join(_text(made_by.get(k), 40) for k in ("name", "version") if made_by.get(k)),
        at=datetime.now(UTC), findings=findings, unknowns=unknowns,
        not_applicable=not_applicable,
        checks=frozenset(c for c in checks if isinstance(c, str) and c in known)
        if isinstance(checks, list) else known,
        html=html.resolve() if html.is_file() else None, data=data)
    return r


def product_of(data: dict) -> str | None:
    """The product the earlier report was scanned with, as --product names it
    (id, or id:component when it named one component), if any."""
    product = (data.get("target") or {}).get("product")
    if not isinstance(product, dict) or not isinstance(product.get("id"), str):
        return None
    components = product.get("components")
    one = (components[0] if isinstance(components, list) and len(components) == 1
           and isinstance(components[0], str) else None)
    return clean_server_text(product["id"] + (f":{one}" if one else ""), 120)
