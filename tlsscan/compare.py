"""Compare a scan with an earlier JSON report (tlsscan --json) of the same target.

Findings are matched by id. A finding that the earlier report had but the new
scan did not evaluate (its test was not selected, or it no longer applies) is
"not re-checked", never "fixed": only a green result counts as fixed. The other
way round, a red or orange finding from a check the baseline did not run is a
"new check", never "worse".
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .findings import CERT_FINDING_IDS, FINDING_INPUTS, FINDING_SECTIONS, Finding, Severity
from .scanner import ScanResult

_RANK = {"green": 0, "orange": 1, "red": 2}


class CompareError(Exception):
    """The baseline file cannot be used."""


@dataclass
class Change:
    id: str
    title: str
    before: str | None  # colour in the baseline, None if absent there
    after: str | None   # colour now, None if not evaluated now

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "before": self.before, "after": self.after}


@dataclass
class Comparison:
    baseline: str
    baseline_scanned: str | None
    warnings: list[str] = field(default_factory=list)
    fixed: list[Change] = field(default_factory=list)      # red/orange -> green
    improved: list[Change] = field(default_factory=list)   # red -> orange
    unchanged: list[Change] = field(default_factory=list)  # still red/orange, same colour
    worse: list[Change] = field(default_factory=list)      # colour went up, or new red/orange
    not_rechecked: list[Change] = field(default_factory=list)
    # red/orange now, from a check the baseline did not run (its test was not
    # selected, the tlsscan that wrote it did not have it, or it had no result)
    new_checks: list[Change] = field(default_factory=list)

    def to_dict(self) -> dict:
        out = {"baseline": self.baseline, "baseline_scanned": self.baseline_scanned,
               "warnings": self.warnings}
        for name in ("fixed", "improved", "unchanged", "worse", "not_rechecked", "new_checks"):
            out[name] = [c.to_dict() for c in getattr(self, name)]
        return out


def load_baseline(path: str | Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as e:
        raise CompareError(f"cannot read {path}: {e.strerror}") from e
    except json.JSONDecodeError as e:
        raise CompareError(f"{path} is not JSON: {e.msg} (line {e.lineno})") from e
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise CompareError(f"{path} is not a tlsscan --json report (no 'findings' list)")
    return data


def compare(baseline: dict, path: str | Path, r: ScanResult,
            findings: list[Finding]) -> Comparison:
    cmp = Comparison(str(path), baseline.get("started"))
    target = baseline.get("target") or {}
    if (target.get("host"), target.get("port")) != (r.host, r.port):
        cmp.warnings.append(
            f"baseline is for {target.get('host')}:{target.get('port')}, "
            f"this scan is for {r.host}:{r.port}")
    if target.get("scheme") not in (None, r.scheme):  # older reports have no scheme
        cmp.warnings.append(f"baseline scanned {target['scheme']}://, this scan {r.scheme}://")
    before = {f["id"]: f for f in baseline["findings"]
              if isinstance(f, dict) and f.get("severity") in _RANK}
    now = {f.id: f for f in findings}
    reached = _reached_tls(baseline)
    if not reached:
        cmp.warnings.append(
            "the baseline scan reached no TLS handshake (the server was down, or did not "
            "speak TLS then), so it checked nothing: no finding of this scan counts as worse")

    for fid, old in before.items():
        new = now.get(fid)
        b = old["severity"]
        a = new.severity.colour if new else None
        if fid == "no-tls" and new is None and any(r.protocols.values()):
            a = "green"  # every scan evaluates no-tls: absent now means TLS works
        title = new.title if new else old.get("title", fid)
        if fid == "no-tls" and a == "green":
            title = "TLS handshake possible"
        change = Change(fid, title, b, a)
        if a is None:
            if b != "green":
                cmp.not_rechecked.append(change)
        elif _RANK[a] < _RANK[b]:
            (cmp.fixed if a == "green" else cmp.improved).append(change)
        elif _RANK[a] > _RANK[b]:
            cmp.worse.append(change)
        elif a != "green":
            cmp.unchanged.append(change)
    checked = _checked_by(baseline, r.sections) if reached else (lambda _fid: False)
    for fid, new in now.items():
        if fid not in before and new.severity != Severity.OK:
            change = Change(fid, new.title, None, new.severity.colour)
            (cmp.worse if checked(fid) else cmp.new_checks).append(change)
    return cmp


def _reached_tls(baseline: dict) -> bool:
    """False when the baseline scan completed no handshake at all (its only finding
    is no-tls), so that it evaluated nothing."""
    if any(isinstance(f, dict) and f.get("id") == "no-tls" for f in baseline["findings"]):
        return False
    protocols = baseline.get("protocols")
    return not (isinstance(protocols, dict) and protocols and not any(protocols.values()))


def _checked_by(baseline: dict, now_sections: set[str]):
    """Whether the baseline evaluated a finding id: its test ran (`sections`) and
    did not end in an unknown, and, for a finding built from several sections, all
    of them that ran now ran then too. A red/orange finding absent from a baseline
    that did not evaluate it is not a regression: the problem may well predate it."""
    sections = baseline.get("sections")
    unknown = {u.get("id") for u in baseline.get("unknown") or () if isinstance(u, dict)}

    def checked(fid: str) -> bool:
        if fid in unknown or ("certificate" in unknown and fid in CERT_FINDING_IDS):
            return False
        needs = FINDING_SECTIONS.get(fid)
        if not isinstance(sections, list) or needs is None:
            return True  # nothing says it was not checked
        ran = set(sections)
        return bool(needs & ran) and FINDING_INPUTS.get(fid, set()) & now_sections <= ran
    return checked
