"""Compare a scan with an earlier JSON report (tlsscan --json) of the same target.

Findings are matched by id. A finding that the earlier report had but the new
scan did not evaluate (its test was not selected, or it no longer applies) is
"not re-checked", never "fixed": only a green result counts as fixed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .findings import Finding, Severity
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

    def to_dict(self) -> dict:
        out = {"baseline": self.baseline, "baseline_scanned": self.baseline_scanned,
               "warnings": self.warnings}
        for name in ("fixed", "improved", "unchanged", "worse", "not_rechecked"):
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
    before = {f["id"]: f for f in baseline["findings"]
              if isinstance(f, dict) and f.get("severity") in _RANK}
    now = {f.id: f for f in findings}

    for fid, old in before.items():
        new = now.get(fid)
        b = old["severity"]
        a = new.severity.colour if new else None
        title = new.title if new else old.get("title", fid)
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
    for fid, new in now.items():
        if fid not in before and new.severity != Severity.OK:
            cmp.worse.append(Change(fid, new.title, None, new.severity.colour))
    return cmp
