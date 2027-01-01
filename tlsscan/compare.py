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
new check. An extension's finding built from several sections (its finding_inputs,
such as a network probe merged with a configuration review) is judged the same way.

Accepted risks (accept.py) are compared apart from the colours, which they do not
change: a red or orange finding that is accepted now and was not in the baseline is
"accepted", and one that the baseline had accepted and that counts again (its
acceptance expired, was removed, or no longer covers its severity) is "acceptance
ended".

The extensions' parts of the comparison are made last, with the findings' part.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .findings import (
    CERT_FINDING_IDS,
    RESCOPED_FINDING_IDS,
    Finding,
    Severity,
    finding_inputs,
    finding_sections,
    judged_with_less,
    not_applicable,
)
from .scanner import ScanResult
from .text import clean_server_text

if TYPE_CHECKING:
    from .extension import ExtensionChanges

_RANK = {"green": 0, "orange": 1, "red": 2}


class CompareError(Exception):
    """The baseline file cannot be used."""


@dataclass
class Change:
    id: str
    title: str
    before: str | None  # colour in the baseline, None if absent there
    after: str | None   # colour now, None if not evaluated now
    note: str = ""      # why an acceptance ended

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "before": self.before, "after": self.after} \
            | ({"note": self.note} if self.note else {})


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
    # red/orange findings accepted now but not in the baseline, and those that the
    # baseline had accepted and that count again
    accepted: list[Change] = field(default_factory=list)
    no_longer_accepted: list[Change] = field(default_factory=list)
    # The extensions' parts of the comparison (see extension.py), by extension name
    extensions: dict[str, ExtensionChanges] = field(default_factory=dict)

    def to_dict(self) -> dict:
        out = {"baseline": self.baseline, "baseline_scanned": self.baseline_scanned,
               "warnings": self.warnings}
        for name in ("fixed", "improved", "unchanged", "worse", "not_rechecked", "new_checks",
                     "accepted", "no_longer_accepted"):
            out[name] = [c.to_dict() for c in getattr(self, name)]
        for changes in self.extensions.values():
            out.update(changes.to_dict())
        return out


# A --json report is far smaller: a larger file is not one, and is not read
MAX_REPORT_SIZE = 16 * 1024 * 1024


class ReportFileError(Exception):
    """An earlier report passed back in cannot be read as a --json report."""


def read_json_report(path: str | Path) -> tuple[dict, bytes]:
    """An earlier --json report (--compare, --with, --from, a fleet's previous run):
    its JSON object and its bytes. Any file may be passed in, so every way it can be
    unusable raises ReportFileError: too large, unreadable, not UTF-8, not JSON,
    nested too deeply to parse, or without a 'findings' list."""
    p = Path(path)
    try:
        if p.stat().st_size > MAX_REPORT_SIZE:
            raise ReportFileError(f"{p}: larger than 16 MiB, not a --json report")
        raw = p.read_bytes()
    except OSError as e:
        raise ReportFileError(f"cannot read {p}: {e.strerror}") from e
    try:
        data = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as e:
        raise ReportFileError(f"{p} is not UTF-8 text (byte {e.start})") from e
    except json.JSONDecodeError as e:
        raise ReportFileError(f"{p} is not JSON: {e.msg} (line {e.lineno})") from e
    except RecursionError as e:
        raise ReportFileError(f"{p} is nested too deeply to be a --json report") from e
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ReportFileError(f"{p} is not a --json report (no 'findings' list)")
    return data, raw


def load_baseline(path: str | Path) -> dict:
    try:
        return read_json_report(path)[0]
    except ReportFileError as e:
        raise CompareError(str(e)) from e


def compare(baseline: dict, path: str | Path, r: ScanResult,
            findings: list[Finding]) -> Comparison:
    # The baseline is a file the user passes in, which may have been edited by hand:
    # every value of it that a report prints is cleaned like server text (_shown).
    started = baseline.get("started")
    cmp = Comparison(str(path), None if started is None else _shown(started))
    target = baseline.get("target") or {}
    if (target.get("host"), target.get("port")) != (r.host, r.port):
        cmp.warnings.append(
            f"baseline is for {_shown(target.get('host'))}:{_shown(target.get('port'))}, "
            f"this scan is for {r.host}:{r.port}")
    if target.get("scheme") not in (None, r.scheme):  # older reports have no scheme
        cmp.warnings.append(f"baseline scanned {_shown(target['scheme'])}://, "
                            f"this scan {r.scheme}://")
    before = {_shown(f["id"]): f for f in baseline["findings"]
              if isinstance(f, dict) and isinstance(f.get("id"), str)
              and f.get("severity") in _RANK}
    now = {f.id: f for f in findings}
    # Nothing to judge now (TLS 1.2 off, no CBC suite in it): what was wrong is gone
    gone = {n.id: n for n in not_applicable(r)}
    reached = _reached_tls(baseline)
    if not reached:
        cmp.warnings.append(
            "the baseline scan reached no TLS handshake (the server was down, or did not "
            "speak TLS then), so it checked nothing: no finding of this scan counts as worse")

    inputs = finding_inputs(r)
    checked = (_checked_by(baseline, r.sections, finding_sections(r), inputs) if reached
               else (lambda _fid, whole=True: False))
    for fid, old in before.items():
        new = now.get(fid)
        b = old["severity"]
        a = new.severity.colour if new else ("green" if fid in gone else None)
        if fid == "no-tls" and new is None and any(r.protocols.values()):
            a = "green"  # every scan evaluates no-tls: absent now means TLS works
        title = new.title if new else gone[fid].title if fid in gone else _shown(
            old.get("title", fid))
        if fid == "no-tls" and a == "green":
            title = "TLS handshake possible"
        change = Change(fid, title, b, a)
        if a is not None and _RANK[a] < _RANK[b] and (
                _fix_unseen(fid, baseline, r, b) or not _inputs_rechecked(fid, baseline, r)):
            # What may have caused it (CA certificates, or a test) went unchecked.
            a = change.after = None
            change.title = _shown(old.get("title", fid))
        if a is None:
            if b != "green":
                cmp.not_rechecked.append(change)
        elif _RANK[a] < _RANK[b]:
            (cmp.fixed if a == "green" else cmp.improved).append(change)
        elif _RANK[a] > _RANK[b]:
            # A rescoped finding is judged again by what the baseline could see.
            if _seen_only_now(fid, baseline, r, b) if _rescoped(fid, r) \
                    else not checked(fid):
                cmp.new_checks.append(change)
            else:
                cmp.worse.append(change)
        elif a != "green":
            then = _baseline_view(fid, baseline, r)
            if then is None or (then != _UNMEASURED and _RANK[then] >= _RANK[b]):
                cmp.unchanged.append(change)
                continue
            # Same colour, but only through what the baseline could not see.
            old_part = Change(fid, _shown(old.get("title", fid)), b, then)
            if then == _UNMEASURED or not _inputs_rechecked(fid, baseline, r):
                old_part.after = None
                cmp.not_rechecked.append(old_part)
            else:
                (cmp.fixed if then == "green" else cmp.improved).append(old_part)
            cmp.new_checks.append(Change(fid, title, None, a))
    for fid, new in now.items():
        if fid not in before and new.severity != Severity.OK:
            change = Change(fid, new.title, None, new.severity.colour)
            was_checked = checked(fid)
            if fid in inputs and reached:
                # Absent from a baseline that ran only some of its sections and found
                # nothing there (mozilla-intermediate with the groups test only, and
                # none outside the profile): that part was checked, the rest was not.
                was_checked = checked(fid, whole=False) \
                    and not _seen_only_now(fid, baseline, r, "green")
            (cmp.worse if was_checked else cmp.new_checks).append(change)
    _compare_acceptances(cmp, before, findings)
    # The extensions' parts come last: they may need to know which findings got
    # worse and which are new checks.
    for name, ext in r.extensions.items():
        changes = ext.compare(baseline, cmp)
        if changes is not None:
            cmp.extensions[name] = changes
    return cmp


def _compare_acceptances(cmp: Comparison, before: dict[str, dict],
                         findings: list[Finding]) -> None:
    """The red and orange findings whose acceptance began or ended since the baseline."""
    for f in findings:
        if f.severity == Severity.OK:
            continue
        old = before.get(f.id)
        was = isinstance(old, dict) and isinstance(old.get("accepted"), dict)
        if f.accepted is not None and not was:
            cmp.accepted.append(Change(f.id, f.title, old["severity"] if old else None,
                                       f.severity.colour, f.accepted.describe()))
        elif f.accepted is None and was:
            cmp.no_longer_accepted.append(Change(
                f.id, f.title, old["severity"], f.severity.colour,
                f.acceptance_note or "no acceptance of it in this run: it counts again"))


def _shown(value: object) -> str:
    """A value of the baseline, made safe to print (see text.clean_server_text)."""
    return clean_server_text(str(value))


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


def _rescoped(fid: str, r: ScanResult) -> bool:
    """Whether `fid` can be judged again with only what the baseline could see
    (judged_with_less): tlsscan's rescoped findings, and every finding built from
    several sections, tlsscan's or an extension's."""
    return fid in RESCOPED_FINDING_IDS or fid in finding_inputs(r)


# _baseline_view: this scan measured none of what the baseline could see of a finding
_UNMEASURED = "unmeasured"


def _baseline_view(fid: str, baseline: dict, r: ScanResult) -> str | None:
    """The colour of `fid` in this scan, judged by what the baseline could see;
    _UNMEASURED when this scan measured none of that (a probe that did not run, a
    certificate it could not fetch); None when that cannot be told: `fid` has one
    fixed scope, or the baseline read some CA certificates but not all, so its colour
    may come from one that it did read."""
    if not _rescoped(fid, r):
        return None
    if fid in CHAIN_FINDING_IDS and _read_cas(baseline) \
            and _baseline_cert(baseline).get("intermediates_checked") is not True:
        return None
    then = _judged_as_baseline(fid, baseline, r)
    return then.severity.colour if then else _UNMEASURED


def _inputs_rechecked(fid: str, baseline: dict, r: ScanResult) -> bool:
    """Whether this scan ran every test that the baseline's `fid` was built from."""
    ran = _strings(baseline.get("sections"))
    inputs = finding_inputs(r).get(fid, set())
    return (inputs if ran is None else inputs & ran) <= r.sections


def _seen_only_now(fid: str, baseline: dict, r: ScanResult, before: str) -> bool:
    """True when `fid` got worse only through what the baseline could not see:
    judged as the baseline could have judged it, it is no worse than the baseline's
    colour. When this scan measured none of what the baseline could see, all that
    made it worse is new: a regression needs that part measured again."""
    if not _rescoped(fid, r):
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


def _checked_by(baseline: dict, now_sections: set[str], sections: dict[str, set[str]],
                inputs: dict[str, set[str]]):
    """Whether the baseline evaluated a finding id: the tlsscan that wrote it had
    the check (`checks`), its test ran (`sections`) and did not end in an unknown,
    and, for a finding built from several sections (`inputs`), all of them that ran
    now ran then too, unless `whole` is False (the caller judges that part). A
    red/orange finding absent from a baseline that did not evaluate it is not a
    regression: the problem may well predate it."""
    ran = _strings(baseline.get("sections"))
    known = _strings(baseline.get("checks"))
    unknown = baseline.get("unknown")
    unknown = {u.get("id") for u in unknown if isinstance(u, dict)
               and isinstance(u.get("id"), str)} if isinstance(unknown, list) else set()

    def checked(fid: str, whole: bool = True) -> bool:
        if fid in unknown or ("certificate" in unknown and fid in CERT_FINDING_IDS):
            return False
        had_check = fid in known if known is not None else fid not in ADDED_WITH_CHECKS_LIST
        if not had_check:
            return False  # the tlsscan that wrote the baseline could not evaluate it
        needs = sections.get(fid)
        if ran is None or needs is None:
            return True  # nothing says it was not checked
        return bool(needs & ran) and (
            not whole or inputs.get(fid, set()) & now_sections <= ran)
    return checked
