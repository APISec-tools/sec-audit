"""Compare a scan with an earlier JSON report (tlsscan --json) of the same target.

Findings are matched by id. A finding that the earlier report had but the new
scan did not evaluate (its test was not selected, or it no longer applies) is
"not re-checked", never "fixed": only a green result counts as fixed. So is a
cert-key or cert-signature finding that looks better while this scan could not
check the intermediate certificates, which may be what the baseline flagged, and
a mozilla-intermediate finding that looks better while this scan did not run every
test the baseline built it from.

The other way round, a red or orange finding from a check the baseline did not
run is a "new check", never "worse". So is a cert-key or cert-signature finding
that got worse only through intermediate certificates the baseline could not
check, and a mozilla-intermediate finding whose cause is in a test the baseline
did not run. When a finding keeps its colour only through such a part, what the
baseline had flagged is gone: it is listed as fixed (or improved), and the rest as a
new check.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .findings import (
    CERT_FINDING_IDS,
    FINDING_INPUTS,
    FINDING_SECTIONS,
    RESCOPED_FINDING_IDS,
    Finding,
    Severity,
    judged_with_less,
)
from .scanner import ScanResult

if TYPE_CHECKING:
    from .completion import Completion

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
class CheckChange:
    """A production-setup check whose status changed since the baseline."""
    id: str
    title: str
    before: str | None  # status in the baseline, None if it had no such check
    after: str
    kind: str           # "progress", "regress" or "changed"

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "before": self.before,
                "after": self.after, "kind": self.kind}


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
    # Production setup: checks whose status changed (None: no completion report now)
    prod_checks: list[CheckChange] | None = None

    def to_dict(self) -> dict:
        out = {"baseline": self.baseline, "baseline_scanned": self.baseline_scanned,
               "warnings": self.warnings}
        for name in ("fixed", "improved", "unchanged", "worse", "not_rechecked", "new_checks"):
            out[name] = [c.to_dict() for c in getattr(self, name)]
        out["prod_checks"] = ([c.to_dict() for c in self.prod_checks]
                              if self.prod_checks is not None else None)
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
            findings: list[Finding], comp: Completion | None = None) -> Comparison:
    cmp = Comparison(str(path), baseline.get("started"))
    if comp is not None:
        cmp.prod_checks = compare_checks(baseline, comp, cmp.warnings)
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

    checked = _checked_by(baseline, r.sections) if reached else (lambda _fid: False)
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
        if a is not None and _RANK[a] < _RANK[b] and (
                _fix_unseen(fid, baseline, r, b) or not _inputs_rechecked(fid, baseline, r)):
            # What may have caused it (CA certificates, or a test) went unchecked.
            a = change.after = None
            change.title = old.get("title", fid)
        if a is None:
            if b != "green":
                cmp.not_rechecked.append(change)
        elif _RANK[a] < _RANK[b]:
            (cmp.fixed if a == "green" else cmp.improved).append(change)
        elif _RANK[a] > _RANK[b]:
            # A rescoped finding is judged again by what the baseline could see.
            if _seen_only_now(fid, baseline, r, b) if fid in RESCOPED_FINDING_IDS \
                    else not checked(fid):
                cmp.new_checks.append(change)
            else:
                cmp.worse.append(change)
        elif a != "green":
            then = _baseline_view(fid, baseline, r)
            if then is None or _RANK[then] >= _RANK[b]:
                cmp.unchanged.append(change)
                continue
            # Same colour, but only through what the baseline could not see.
            old_part = Change(fid, old.get("title", fid), b, then)
            if not _inputs_rechecked(fid, baseline, r):
                old_part.after = None
                cmp.not_rechecked.append(old_part)
            else:
                (cmp.fixed if then == "green" else cmp.improved).append(old_part)
            cmp.new_checks.append(Change(fid, title, None, a))
    for fid, new in now.items():
        if fid not in before and new.severity != Severity.OK:
            change = Change(fid, new.title, None, new.severity.colour)
            was_checked = checked(fid)
            if fid == "mozilla-intermediate" and reached:
                # Absent from a baseline that ran only the groups test and found none
                # outside the profile: that part was checked, the ciphers were not.
                was_checked = not _seen_only_now(fid, baseline, r, "green")
            (cmp.worse if was_checked else cmp.new_checks).append(change)
    return cmp


# Findings that also judge the CA certificates of the chain, when they were checked.
CHAIN_FINDING_IDS = frozenset({"cert-key", "cert-signature"})


def _baseline_cert(baseline: dict) -> dict:
    cert = baseline.get("certificate")
    return cert if isinstance(cert, dict) else {}


def _fix_unseen(fid: str, baseline: dict, r: ScanResult, before: str) -> bool:
    """True when `fid` looks better only because this scan could not check the CA
    certificates that may have made it red in the baseline. That needs a red
    baseline that read some of them: an orange cert-key or cert-signature always
    comes from the server's own certificate, and a baseline that read no CA
    certificate was red because of the server's own too."""
    if fid not in CHAIN_FINDING_IDS or r.cert is None or r.cert.intermediates_checked:
        return False
    return before == "red" and _read_cas(baseline)


def _read_cas(baseline: dict) -> bool:
    """Whether the baseline read at least one CA certificate of the chain."""
    cert = _baseline_cert(baseline)
    return (isinstance(cert.get("intermediates"), list) and bool(cert["intermediates"])) \
        or isinstance(cert.get("trust_anchor"), dict)


def _baseline_view(fid: str, baseline: dict, r: ScanResult) -> str | None:
    """The colour of `fid` in this scan, judged by what the baseline could see, or
    None when that cannot be told: `fid` has one fixed scope, or the baseline read some
    CA certificates but not all, so its colour may come from one that it did read."""
    if fid not in RESCOPED_FINDING_IDS:
        return None
    if fid in CHAIN_FINDING_IDS and _read_cas(baseline) \
            and _baseline_cert(baseline).get("intermediates_checked") is not True:
        return None
    then = _judged_as_baseline(fid, baseline, r)
    return then.severity.colour if then else "green"


def _inputs_rechecked(fid: str, baseline: dict, r: ScanResult) -> bool:
    """Whether this scan ran every test that the baseline's `fid` was built from."""
    ran = _strings(baseline.get("sections"))
    inputs = FINDING_INPUTS.get(fid, set())
    return (inputs if ran is None else inputs & ran) <= r.sections


def _seen_only_now(fid: str, baseline: dict, r: ScanResult, before: str) -> bool:
    """True when `fid` got worse only through what the baseline could not see:
    judged as the baseline could have judged it, it is no worse than the baseline's
    colour."""
    if fid not in RESCOPED_FINDING_IDS:
        return False
    then = _judged_as_baseline(fid, baseline, r)
    return _RANK[then.severity.colour if then else "green"] <= _RANK[before]


def _judged_as_baseline(fid: str, baseline: dict, r: ScanResult) -> Finding | None:
    """`fid` of this scan with only what the baseline could see (judged_with_less). It
    saw the intermediates only if it says `intermediates_checked: true` (older reports
    have no such field: they never checked them), the trust anchor only if it also has
    a `trust_anchor` field, the newer scope of these findings only if it has a `checks`
    list, and only the tests in its `sections` list, when it has one."""
    cert = _baseline_cert(baseline)
    saw_chain = cert.get("intermediates_checked") is True
    return judged_with_less(r, fid, intermediates=saw_chain,
                            trust_anchor=saw_chain and "trust_anchor" in cert,
                            newer_scope=_strings(baseline.get("checks")) is not None,
                            sections=_strings(baseline.get("sections")))


def _reached_tls(baseline: dict) -> bool:
    """False when the baseline scan completed no handshake at all (its only finding
    is no-tls), so that it evaluated nothing."""
    if any(isinstance(f, dict) and f.get("id") == "no-tls" for f in baseline["findings"]):
        return False
    protocols = baseline.get("protocols")
    return not (isinstance(protocols, dict) and protocols and not any(protocols.values()))


# Finding ids that came with the report's `checks` list: a baseline without that
# list was written by a tlsscan that could not evaluate them. Ids added later are
# simply missing from the baseline's `checks`.
ADDED_WITH_CHECKS_LIST = frozenset({"hsts", "renegotiation", "compression"})


def _strings(value) -> set[str] | None:
    """The strings of a JSON list, or None if `value` is not a list. The baseline is
    a file the user supplied: any other shape counts as absent, never as an error."""
    if not isinstance(value, list):
        return None
    return {x for x in value if isinstance(x, str)}


def _checked_by(baseline: dict, now_sections: set[str]):
    """Whether the baseline evaluated a finding id: the tlsscan that wrote it had
    the check (`checks`), its test ran (`sections`) and did not end in an unknown,
    and, for a finding built from several sections, all of them that ran now ran
    then too. A red/orange finding absent from a baseline that did not evaluate it
    is not a regression: the problem may well predate it."""
    ran = _strings(baseline.get("sections"))
    known = _strings(baseline.get("checks"))
    unknown = baseline.get("unknown")
    unknown = {u.get("id") for u in unknown if isinstance(u, dict)
               and isinstance(u.get("id"), str)} if isinstance(unknown, list) else set()

    def checked(fid: str) -> bool:
        if fid in unknown or ("certificate" in unknown and fid in CERT_FINDING_IDS):
            return False
        had_check = fid in known if known is not None else fid not in ADDED_WITH_CHECKS_LIST
        if not had_check:
            return False  # the tlsscan that wrote the baseline could not evaluate it
        needs = FINDING_SECTIONS.get(fid)
        if ran is None or needs is None:
            return True  # nothing says it was not checked
        return bool(needs & ran) and FINDING_INPUTS.get(fid, set()) & now_sections <= ran
    return checked


# Production-setup check statuses, from least to most done. A check that went up
# made progress; down, it regressed.
_DONE_RANK = {"failed": 0, "to-do": 1, "attested": 2, "verified-attested": 3, "verified": 3,
              "not-applicable": 3}


def compare_checks(baseline: dict, comp: Completion, warnings: list[str]) -> list[CheckChange]:
    """The production-setup checks whose status differs from the baseline's
    prod_setup.checks. A check the baseline did not have counts as changed."""
    prod = baseline.get("prod_setup")
    if not isinstance(prod, dict) or not isinstance(prod.get("checks"), list):
        warnings.append("the baseline has no production-setup report: check statuses "
                        "are not compared")
        return []
    if prod.get("product") != comp.product_id:
        warnings.append(f"the baseline's production-setup report is for "
                        f"{prod.get('product')}, not {comp.product_id}: check statuses "
                        "are not compared")
        return []
    before = {c["id"]: c.get("status") for c in prod["checks"]
              if isinstance(c, dict) and isinstance(c.get("id"), str)
              and c.get("status") in _DONE_RANK}
    out = []
    for cs in comp.checks:
        then, now = before.get(cs.check.id), cs.status
        if then == now:
            continue
        if then is None:
            kind = "changed"
        elif _DONE_RANK[now] > _DONE_RANK[then]:
            kind = "progress"
        elif _DONE_RANK[now] < _DONE_RANK[then]:
            kind = "regress"
        else:
            kind = "changed"
        out.append(CheckChange(cs.check.id, cs.check.title, then, now, kind))
    order = {"regress": 0, "changed": 1, "progress": 2}
    out.sort(key=lambda c: order[c.kind])
    return out
