"""The production-setup completion report: where each check of a product's
production checklist (the KB's [[prod_checks]]) stands.

Three things decide it: the findings of this scan and of earlier reports of the
same host's other components (--with), and what the user attests for the parts no
tool can see (--attest). A measurement always beats an attestation: a check attested
done whose findings are red or orange is failed, and the report says so.

The same file records accepted risks, which expire (tlsscan.accept): a red or
orange finding accepted in its [findings.<id>] table, and the part of a check that
is still to do, with status "accepted-risk" in its [checks.<id>] table. A check whose
red and orange findings are all accepted, or whose open part is, has the status
"accepted-risk": not done, not failed. An acceptance of a check never covers a red or
orange finding: accept the finding itself, which is also what the exit code counts.
"""

from __future__ import annotations

import difflib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from tlsscan.accept import (
    MAX_REASON,
    MAX_TICKET,
    Acceptance,
    apply_acceptances,
    date_error,
    is_date,
    parse_acceptances,
    read_toml,
    term_error,
    unknown_id_hint,
    unknown_key,
)
from tlsscan.cli import TESTS
from tlsscan.findings import FINDING_IDS, FINDING_SECTIONS, Finding, NotApplicable, Severity
from tlsscan.text import clean_server_text

from .findings import PROD_FINDING_IDS, PROD_FINDING_SECTIONS
from .kb import PROD_SECTIONS, ProdCheck, Product

# Check statuses, worst first
FAILED = "failed"
TO_DO = "to-do"
RISK_ACCEPTED = "accepted-risk"
ATTESTED = "attested"
VERIFIED_ATTESTED = "verified-attested"
VERIFIED = "verified"
NOT_APPLICABLE = "not-applicable"              # on someone's word (the attestation file)
NOT_APPLICABLE_SETUP = "not-applicable-setup"  # measured: nothing to judge on this setup
STATUSES = (FAILED, TO_DO, RISK_ACCEPTED, ATTESTED, VERIFIED_ATTESTED, VERIFIED,
            NOT_APPLICABLE_SETUP, NOT_APPLICABLE)
NOT_APPLICABLE_ANY = (NOT_APPLICABLE_SETUP, NOT_APPLICABLE)
DONE = (VERIFIED, VERIFIED_ATTESTED, ATTESTED)
# Done, split by evidence: measured by a scan (whether or not also attested), or only
# on someone's word
MEASURED_DONE = (VERIFIED, VERIFIED_ATTESTED)

# What a user may attest
ATTEST_DONE = "done"
ATTEST_NOT_APPLICABLE = "not-applicable"
ATTEST_NOT_DONE = "not-done"
ATTEST_ACCEPTED_RISK = "accepted-risk"
ATTEST_STATUSES = (ATTEST_DONE, ATTEST_NOT_APPLICABLE, ATTEST_NOT_DONE, ATTEST_ACCEPTED_RISK)

_ACCEPT_ONLY_KEYS = {"expires", "reason", "ticket"}
_ENTRY_KEYS = {"status", "by", "date", "note"} | _ACCEPT_ONLY_KEYS
_TOP_KEYS = {"product", "checks", "findings"}
MAX_NOTE = 500
# Every finding id an attestation file may accept: tlsscan's and prodscan's
ACCEPTABLE_FINDINGS = frozenset(FINDING_IDS | set(PROD_FINDING_IDS))

_COLOUR = {"green": Severity.OK, "orange": Severity.COULD, "red": Severity.MUST}

# How to get a scan to evaluate a finding, by the section that evaluates it
SECTION_HOW = {
    "versions": "with --tests versions",
    "ciphers": "with --tests ciphers",
    "groups": "with --tests pqc",
    "http": "with --tests http",
    "certs": "with --tests certs",
    "prodsetup": "with a scan of the product's https:// port (the probes)",
    "config": "with --config deployment.toml (a copy of the file)",
}
_FROM_OUTSIDE = "from a host outside the DMZ, with --outside"
_OUTSIDE_ONLY = {"prod-admin-exposed", "prod-internal-ports"}


class AttestationError(Exception):
    """The attestation file is unusable (a usage error: exit 3)."""


class EvidenceError(Exception):
    """An earlier report given with --with is unusable or for another system."""


@dataclass(frozen=True)
class Attestation:
    check: str
    status: str             # done | not-applicable | not-done | accepted-risk
    by: str = ""            # cleaned
    date: date | None = None
    note: str = ""          # cleaned, at most MAX_NOTE characters
    # accepted-risk only: the last day it holds, why, and the risk register's entry
    expires: date | None = None
    reason: str = ""        # cleaned, at most MAX_REASON characters
    ticket: str = ""        # cleaned

    def describe(self) -> str:
        """For an accepted risk: "risk accepted by X on D, until E: reason (ticket)"."""
        ticket = f" ({self.ticket})" if self.ticket else ""
        return (f"risk accepted by {self.by} on {_iso(self.date)}, until {_iso(self.expires)}: "
                f"{self.reason}{ticket}")


@dataclass
class Attestations:
    path: str
    entries: dict[str, Attestation] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)   # lines ignored, stale dates
    findings: dict[str, Acceptance] = field(default_factory=dict)  # accepted risks
    today: date = field(default_factory=date.today)  # the day expiries are judged on

    def accept(self, findings: Iterable[Finding]) -> None:
        """Mark this scan's findings that the file's [findings.<id>] tables accept."""
        apply_acceptances(findings, self.findings, self.today)


def _iso(d: date | None) -> str:
    return d.isoformat() if d is not None else "?"


# Evidence.label of the scan being reported
THIS_SCAN = "this scan"


@dataclass
class Evidence:
    """The findings of one scan: this one, or an earlier report (--with)."""
    label: str                      # "this scan", or "gateway.json (2026-12-20)"
    component: str | None           # the component scanned, if the scan named one
    findings: dict[str, Severity]   # finding id -> severity; absent: not evaluated
    sections: set[str] = field(default_factory=set)        # the scan sections that ran
    outside: bool = False           # the prod-setup probes ran from outside the DMZ
    scanned: bool = False           # a scan of this run, not an earlier report (--with)
    # The checks that ran but had nothing to judge (TLS 1.2 off: no CBC suite in it):
    # finding id -> why, as tlsscan's not_applicable() measured it (cleaned)
    not_applicable: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Measurement:
    finding: str
    severity: Severity | None       # None: not evaluated
    source: str | None              # Evidence.label it came from
    sources: tuple[str, ...] = ()   # every Evidence.label with that severity, source first
    # Not evaluated (severity None), but measured as having nothing to judge: why
    not_applicable: str = ""


@dataclass
class CheckStatus:
    check: ProdCheck
    status: str
    reason: str = ""
    measured: list[Measurement] = field(default_factory=list)
    attestation: Attestation | None = None
    conflict: str = ""              # attested done, measured otherwise
    # The accepted risks that cover its red and orange findings, by finding id
    acceptances: dict[str, Acceptance] = field(default_factory=dict)
    # Why an acceptance of the check or of its findings no longer covers it (expired,
    # or a finding worse than the severity accepted); only when failed or to do
    acceptance_ended: str = ""


@dataclass
class Completion:
    product_id: str
    product_name: str
    reviewed: str
    guidelines: list[str]
    checks: list[CheckStatus]
    notes: list[str] = field(default_factory=list)
    deployment: str | None = None   # vm | k8s: the commands the to-do list shows; None: both
    # The Evidence labels of this run's scans ("this scan", or in a fleet run each
    # target's URL), as opposed to earlier reports (--with)
    scanned: frozenset[str] = frozenset({THIS_SCAN})
    # The findings the scans measured as having nothing to judge on this setup, in the
    # order found: a check is not applicable (setup) only when all of its findings are
    not_applicable: tuple[str, ...] = ()

    def not_applicable_by_check(self) -> list[tuple[str, list[CheckStatus]]]:
        """Each not-applicable finding with the checks it is behind (none: no check of
        this product uses it), so that the summary can account for every one."""
        return [(fid, [cs for cs in self.checks if fid in cs.check.verified_by])
                for fid in self.not_applicable]

    def summary(self) -> dict[str, dict[str, int]]:
        """Per section, and in total: the count of each status, `done` (verified,
        verified and attested, attested), `measured` (the done checks a scan measured:
        verified, or verified and attested; the rest of done is `attested`, on someone's
        word only) and `total`, which leaves out the checks that do not apply (measured
        or attested)."""
        out: dict[str, dict[str, int]] = {}
        for section in (*PROD_SECTIONS, "total"):
            rows = [c for c in self.checks if section in ("total", c.check.section)]
            counts = {s: sum(c.status == s for c in rows) for s in STATUSES}
            counts["done"] = sum(counts[s] for s in DONE)
            counts["measured"] = sum(counts[s] for s in MEASURED_DONE)
            counts["total"] = len(rows) - sum(counts[s] for s in NOT_APPLICABLE_ANY)
            out[section] = counts
        return out

    def with_status(self, *statuses: str) -> list[CheckStatus]:
        return [c for c in self.checks if c.status in statuses]


# --- attestations ----------------------------------------------------------------------


def load_attestations(path: str | Path, checks: Iterable[ProdCheck], product_id: str,
                      *, today: date | None = None,
                      max_age_days: int | None = None) -> Attestations:
    """Read and validate an attestation file against the product's checks. Every
    problem is listed in one AttestationError."""
    p = Path(path)
    by_id = {c.id: c for c in checks}
    doc = read_toml(p, "an attestation file", AttestationError)

    errors: list[str] = []
    today = today or date.today()
    out = Attestations(str(p), today=today)
    for key in sorted(set(doc) - _TOP_KEYS):
        errors.append(f"unknown key '{clean_server_text(key)}' (expected product, "
                      "[checks.<id>] and [findings.<id>])")
    if "product" in doc and doc["product"] != product_id:
        errors.append(f"the file is for product '{clean_server_text(str(doc['product']))}', "
                      f"this report is for '{product_id}'")
    entries = doc.get("checks", {})
    if not isinstance(entries, dict):
        errors.append("'checks' must be a table of [checks.<id>] entries")
        entries = {}
    if "findings" in doc:
        out.findings = parse_acceptances(doc["findings"], ACCEPTABLE_FINDINGS, errors, out.notes,
                                         today=today, hint=lambda fid: _finding_hint(fid, by_id),
                                         top_keys=_TOP_KEYS)
    for cid, entry in entries.items():
        where = f"[checks.{clean_server_text(cid)}]"
        check = by_id.get(cid)
        if check is None:
            if cid in ACCEPTABLE_FINDINGS:
                hint = (f"; {clean_server_text(cid)} is a finding: accept it in its own "
                        f'[findings."{clean_server_text(cid)}"] table')
            else:
                hint = unknown_id_hint(cid, by_id, "check")
            errors.append(f"{where}: no such check for {product_id}{hint}")
            continue
        if not isinstance(entry, dict):
            errors.append(f"{where}: must be a table with status, by, date and note")
            continue
        for key in sorted(set(entry) - _ENTRY_KEYS):
            errors.append(f"{where}: {unknown_key(key, _TOP_KEYS)}")
        status = entry.get("status")
        if status not in ATTEST_STATUSES:
            errors.append(f"{where}: 'status' must be one of {', '.join(ATTEST_STATUSES)}")
            continue
        by, when, note = entry.get("by", ""), entry.get("date"), entry.get("note", "")
        if not isinstance(by, str) or not isinstance(note, str):
            errors.append(f"{where}: 'by' and 'note' must be text")
            continue
        if when is not None and not is_date(when):
            errors.append(f"{where}: 'date' must be a date, written without quotes "
                          "(date = 2026-12-20)")
            continue
        accept = {}
        if status == ATTEST_ACCEPTED_RISK:
            accept = _accepted_check(entry, where, errors, today)
            if accept is None:
                continue
        elif set(entry) & _ACCEPT_ONLY_KEYS:
            errors.append(f"{where}: {', '.join(sorted(set(entry) & _ACCEPT_ONLY_KEYS))}: only "
                          "with status = \"accepted-risk\"")
            continue
        if status != ATTEST_NOT_DONE and (not by.strip() or when is None):
            errors.append(f"{where}: a check attested {status} needs 'by' (who checked) and "
                          "'date' (when)")
            continue
        if status == ATTEST_NOT_APPLICABLE and not check.applies_if:
            errors.append(f"{where}: this check applies to every deployment; it cannot be "
                          "attested not-applicable")
            continue
        if not check.manual and status not in (ATTEST_NOT_APPLICABLE, ATTEST_ACCEPTED_RISK):
            out.notes.append(f"{where} ignored: this check is measured, not attested")
            continue
        if when is not None and date_error(when, today):
            errors.append(f"{where}: {date_error(when, today)}")
            continue
        if when is not None and max_age_days is not None and (today - when).days > max_age_days:
            out.notes.append(f"{where}: attested {(today - when).days} days ago, more than "
                             f"{max_age_days}: check it again")
        out.entries[cid] = Attestation(cid, status, clean_server_text(by.strip()), when,
                                       clean_server_text(note.strip(), MAX_NOTE), **accept)
    if errors:
        raise AttestationError(f"{p}:\n  " + "\n  ".join(errors))
    return out


def _accepted_check(entry: dict, where: str, errors: list[str], today: date) -> dict | None:
    """The accepted-risk part of a [checks.<id>] table (expires, reason, ticket), or
    None after adding its problems to `errors`."""
    problems = []
    missing = [k for k in ("by", "date", "expires", "reason") if k not in entry]
    if missing:
        problems.append("a check attested accepted-risk needs " + ", ".join(missing)
                        + " (who accepted the risk, when, until when and why)")
    reason, ticket = entry.get("reason", ""), entry.get("ticket", "")
    if not isinstance(reason, str) or not isinstance(ticket, str):
        problems.append("'reason' and 'ticket' must be text")
    elif "reason" in entry and not reason.strip():
        problems.append("'reason' must not be empty")
    if "by" in entry and isinstance(entry["by"], str) and not entry["by"].strip():
        problems.append("'by' must not be empty")
    expires = entry.get("expires")
    if "expires" in entry and not is_date(expires):
        problems.append("'expires' must be a date, written without quotes (expires = 2027-06-30)")
    elif "expires" in entry and is_date(entry.get("date")):
        problem = term_error(entry["date"], expires)
        if problem:
            problems.append(problem)
    if is_date(entry.get("date")) and date_error(entry["date"], today):
        problems.append(date_error(entry["date"], today))
    if problems:
        errors += [f"{where}: {x}" for x in problems]
        return None
    return {"expires": expires, "reason": clean_server_text(reason.strip(), MAX_REASON),
            "ticket": clean_server_text(ticket.strip(), MAX_TICKET)}


def _finding_hint(fid: str, checks: dict[str, ProdCheck]) -> str | None:
    """Why an id in a [findings.<id>] table is not a finding, when prodscan can tell."""
    if fid in checks:
        return (f"{clean_server_text(fid)} is a check: answer it in its "
                f'[checks."{clean_server_text(fid)}"] table')
    if difflib.get_close_matches(fid, sorted(ACCEPTABLE_FINDINGS), n=1):
        return None  # "did you mean"
    return ("finding ids look like prod-admin-exposed or cbc: the HTML report shows each "
            "finding's id, with the table to copy")


def _comment(text: str) -> list[str]:
    return [f"# {line}".rstrip() for line in text.splitlines() or [""]]


def attestation_template(product: Product, checks: Iterable[ProdCheck], today: date) -> str:
    """A ready-to-fill attestation file: every check with a manual part, with what to
    check and how, as comments. It loads as is (every status not-done)."""
    lines = [
        f"# prodscan attestations for {product.name} ({product.id}), generated "
        f"{today.isoformat()}.",
        "# For each check, set status to \"done\" once you have checked it, or to",
        "# \"not-applicable\" where the check says it may be; give who checked (by) and",
        "# when (date, without quotes). Never write a password, key or token here.",
        "# Pass the file with --attest. A check that prodscan measures cannot be attested:",
        "# its status comes from the scan. The HTML report shows each check's and each",
        "# finding's id, with the table to copy; prodscan --kb-html lists every check.",
        "",
        f'product = "{product.id}"   # keep this line above every [table]',
        "",
        "# To accept a risk rather than fix it, set status = \"accepted-risk\" and add",
        "# expires (at most a year after date) and reason; ticket (your risk register's",
        "# entry) is optional. That covers what the check still has to do. A red or orange",
        "# finding, which is what the exit code counts, is accepted in a table of its own:",
        "#",
        '# [findings."prod-plain-http"]',
        '# severity = "red"      # the worst severity accepted: orange or red',
        '# by = ""',
        f"# date = {today.isoformat()}",
        f"# expires = {(today + timedelta(days=180)).isoformat()}",
        '# reason = ""',
        '# ticket = ""',
    ]
    section = None
    for c in checks:
        if not c.manual:
            continue
        if c.section != section:
            section = c.section
            lines += ["", f"# --- {section} " + "-" * max(3, 70 - len(section))]
        lines += ["", f'[checks."{c.id}"]', *_comment(c.title), *_comment(f"Check: {c.manual}")]
        if c.vm:
            lines += _comment(f"VM: {c.vm}")
        if c.k8s:
            lines += _comment(f"Kubernetes: {c.k8s}")
        if c.applies_if:
            lines += _comment(f"Applies only if {c.applies_if}; otherwise set status to "
                              "\"not-applicable\".")
        if c.automated:
            lines += _comment("prodscan also measures part of it: "
                              + ", ".join(c.verified_by) + ".")
        lines += _comment(f"Source: {c.source}")
        lines += ['status = "not-done"', 'by = ""', f"# date = {today.isoformat()}",
                  'note = ""']
    return "\n".join(lines) + "\n"


# --- evidence --------------------------------------------------------------------------


def evidence_from_scan(findings: Iterable[Finding], component: str | None,
                       sections: Iterable[str], *, outside: bool = False,
                       label: str = THIS_SCAN,
                       not_applicable: Iterable[NotApplicable] = ()) -> Evidence:
    found = {f.id: f.severity for f in findings}
    return Evidence(label, component, found, set(sections), outside, scanned=True,
                    not_applicable={n.id: n.detail for n in not_applicable
                                    if n.id not in found})


def evidence_from_report(data: dict, path: str | Path, host: str, product_id: str) -> Evidence:
    """The findings of an earlier --json report of the same host and product (a
    report of another of its components, typically). Reads target.host,
    target.product (id, components), started, sections, findings and, when present,
    prod_setup.outside.

    The report is a file the user passes in, which could have been edited by hand:
    every value of it that reaches an error or the label is cleaned like server text,
    so that no terminal escape sequence gets through."""
    name = clean_server_text(Path(path).name)
    target = data.get("target") or {}
    product = target.get("product") or {}
    if target.get("host") != host:
        raise EvidenceError(f"{name} is a report for {clean_server_text(str(target.get('host')))}, "
                            f"not {host}")
    if product.get("id") != product_id:
        other = clean_server_text(str(product.get("id"))) if product.get("id") else "(none)"
        raise EvidenceError(f"{name} is a report for product {other}, "
                            f"not {product_id}: rerun it with --product {product_id}")
    components = product.get("components") or []
    started = clean_server_text(str(data.get("started") or "")[:10])
    found: dict[str, Severity] = {}
    for f in data.get("findings", []):
        if isinstance(f, dict) and isinstance(f.get("id"), str) and f.get("severity") in _COLOUR:
            found[f["id"]] = _COLOUR[f["severity"]]
    na = data.get("not_applicable")  # absent from reports made before it existed
    not_applicable = {n["id"]: clean_server_text(str(n.get("detail") or ""))
                      for n in (na if isinstance(na, list) else [])
                      if isinstance(n, dict) and n.get("id") in FINDING_IDS | PROD_FINDING_IDS
                      and n["id"] not in found}
    prod = data.get("prod_setup") or {}
    sections = data.get("sections") or []
    return Evidence(f"{name} ({started})" if started else name,
                    components[0] if len(components) == 1 else None, found,
                    {x for x in sections if isinstance(x, str)}, prod.get("outside") is True,
                    not_applicable=not_applicable)


# --- status ----------------------------------------------------------------------------


def how_to_evaluate(fid: str, ran: set[str] = frozenset(), outside: bool = False) -> str | None:
    """How to rerun so that finding `fid` is evaluated, given the sections that ran
    and whether the probes ran from outside the DMZ. None: what evaluates it ran."""
    if fid in _OUTSIDE_ONLY:
        return None if "prodsetup" in ran and outside else _FROM_OUTSIDE
    sections = FINDING_SECTIONS.get(fid) or PROD_FINDING_SECTIONS.get(fid) or set()
    hows = [how for s, how in SECTION_HOW.items() if s in sections and s not in ran]
    if fid == "prod-default-credentials":  # the probe is opt-in
        hows = [h + " and --try-default-credentials" if h == SECTION_HOW["prodsetup"] else h
                for h in hows] or ["with --try-default-credentials"]
    return " or ".join(hows) if hows else None


def how_to_measure(fids: Iterable[str], ran: set[str] = frozenset(),
                   outside: bool = False) -> list[str]:
    """How to rerun so that every finding of `fids` is evaluated, each step once: the
    fewest of tlsscan's tests that cover the findings only they evaluate, as one
    --tests option (not one per finding), then the other steps."""
    tested = set().union(*TESTS.values())
    tests_for: dict[str, list[str]] = {}  # finding -> the tests, any of which evaluates it
    other = []
    for fid in fids:
        how = how_to_evaluate(fid, ran, outside)
        if how is None:
            continue
        sections = (FINDING_SECTIONS.get(fid) or PROD_FINDING_SECTIONS.get(fid) or set()) - ran
        tests = [t for t, needs in TESTS.items() if needs & sections]
        if tests and sections <= tested and fid not in _OUTSIDE_ONLY:
            tests_for[fid] = tests
        else:
            other.append(how)
    chosen: list[str] = []
    while tests_for:  # the test that covers the most findings left; ties: TESTS order
        best = max(TESTS, key=lambda t: sum(t in ts for ts in tests_for.values()))
        chosen.append(best)
        tests_for = {f: ts for f, ts in tests_for.items() if best not in ts}
    steps = [f"with --tests {','.join(t for t in TESTS if t in chosen)}"] if chosen else []
    return list(dict.fromkeys(steps + other))


def _measure(check: ProdCheck, evidence: list[Evidence]) -> list[Measurement]:
    """Each finding of the check at its worst across the relevant scans."""
    sources = [e for e in evidence if check.component is None or e.component == check.component]
    out = []
    for fid in check.verified_by:
        seen = [(e.findings[fid], e.label) for e in sources if fid in e.findings]
        if seen:
            severity, label = max(seen, key=lambda x: x[0])
            out.append(Measurement(fid, severity, label,
                                   tuple(dict.fromkeys(lb for s, lb in seen if s == severity))))
        elif na := [e for e in sources if fid in e.not_applicable]:
            out.append(Measurement(fid, None, na[0].label, tuple(e.label for e in na),
                                   not_applicable=na[0].not_applicable[fid] or "nothing to judge"))
        else:
            out.append(Measurement(fid, None, None))
    return out


def _acceptance_ended(m: Measurement, acc: Acceptance, today: date) -> str:
    if acc.expired(today):
        return f"the acceptance of {m.finding} by {acc.by} expired on {acc.expires.isoformat()}"
    return (f"{m.finding} is {m.severity.colour}, worse than the {acc.severity.colour} "
            f"accepted by {acc.by} on {acc.date.isoformat()}")


def check_status(check: ProdCheck, evidence: list[Evidence], att: Attestation | None,
                 component_hint: Callable[[str], str] | None = None,
                 accepted: Mapping[str, Acceptance] | None = None,
                 today: date | None = None) -> CheckStatus:
    """Where `check` stands, given the scans, its attestation and the accepted risks
    of the findings (`accepted`, judged on `today`)."""
    accepted = accepted or {}
    today = today or date.today()
    measured = _measure(check, evidence)
    out = CheckStatus(check, TO_DO, measured=measured, attestation=att)
    bad = [m for m in measured if m.severity is not None and m.severity > Severity.OK]
    out.acceptances = {m.finding: accepted[m.finding] for m in bad if m.finding in accepted
                       and accepted[m.finding].covers(m.severity, today)}
    open_bad = [m for m in bad if m.finding not in out.acceptances]
    ended = [_acceptance_ended(m, accepted[m.finding], today) for m in open_bad
             if m.finding in accepted]
    risk = att is not None and att.status == ATTEST_ACCEPTED_RISK
    if risk and att.expires < today:
        ended.append(f"the risk acceptance of the check by {att.by} expired on "
                     f"{att.expires.isoformat()}")
        risk = False
    missing = [m for m in measured if m.severity is None and not m.not_applicable]
    # Measured as having nothing to judge here: neither green nor to do
    na = [m for m in measured if m.not_applicable]
    na_note = "not applicable on this setup: " + "; ".join(
        f"{m.finding} ({m.source}): {m.not_applicable}" for m in na)
    green = [m for m in measured if m.severity is not None]
    done = att is not None and att.status == ATTEST_DONE
    relevant = [e for e in evidence if check.component is None or e.component == check.component]

    if open_bad:
        out.status = FAILED
        out.reason = ", ".join(f"{m.finding} is {m.severity.colour} ({m.source})"
                               for m in open_bad)
        if done:
            out.conflict = (f"attested done by {att.by} on {att.date}, but {out.reason}: the "
                            "measurement wins")
        elif risk:
            fids = ", ".join(f"[findings.{m.finding}]" for m in open_bad)
            out.conflict = (f"{att.describe()}; but {out.reason}: the acceptance of a check "
                            "covers only what is not measured. To accept a measured risk, "
                            f"accept the finding itself ({fids} of the attestation file)")
    elif bad:  # every red or orange finding is an accepted risk
        out.status = RISK_ACCEPTED
        out.reason = "; ".join(f"{m.finding} is {m.severity.colour} ({m.source}), "
                               + out.acceptances[m.finding].describe() for m in bad)
    elif check.automated and not missing and not green and not check.manual:
        # Measured, and nothing of it applies here: this beats an attestation
        out.status, out.reason = NOT_APPLICABLE_SETUP, na_note
    elif att is not None and att.status == ATTEST_NOT_APPLICABLE:
        out.status, out.reason = NOT_APPLICABLE, f"attested by {att.by} on {att.date}"
    elif check.automated and not missing:
        also = f"; {na_note}" if na else ""
        if not green:  # nothing measured applies; the manual part is what is left
            if done:
                out.status = ATTESTED
                out.reason = f"attested by {att.by} on {att.date}{also}"
            else:
                out.reason = f"{na_note}; the manual part is " + _not_attested(att)
        elif not check.manual:
            out.status = VERIFIED
            out.reason = "measured green (" + ", ".join(
                dict.fromkeys(m.source for m in green if m.source)) + ")" + also
        elif done:
            out.status = VERIFIED_ATTESTED
            out.reason = f"attested by {att.by} on {att.date}{also}"
        else:
            out.reason = "measured green; the manual part is " + _not_attested(att) + also
    elif not check.automated:
        if done:
            out.status, out.reason = ATTESTED, f"attested by {att.by} on {att.date}"
        else:
            out.reason = "the manual part is " + _not_attested(att)
    else:
        if check.component is not None and not relevant:
            hint = (component_hint(check.component) if component_hint else
                    f"scan the {check.component} component (--product "
                    f"{check.product_id}:{check.component}) and pass its report with --with")
            out.reason = f"needs a scan of the {check.component} component: {hint}"
        else:
            ran = set().union(*(e.sections for e in relevant))
            outside = any(e.outside for e in relevant)
            hows = {m.finding: how_to_evaluate(m.finding, ran, outside) for m in missing}
            reruns = how_to_measure(hows, ran, outside)
            silent = [fid for fid, h in hows.items() if h is None]
            parts = []
            if reruns:
                parts.append("not measured: rerun " + "; ".join(reruns))
            if silent:
                parts.append(f"the scan ran but reached no verdict on {', '.join(silent)}")
            if na:
                parts.append(na_note)
            if check.manual and not done:
                parts.append("the manual part is " + _not_attested(att))
            out.reason = "; ".join(parts)
    if out.status == TO_DO and risk:
        # The acceptance covers the manual part: what is left is what was not measured
        covered = {"the manual part is " + _not_attested(att), "measured green"}
        left = "; ".join(x for x in out.reason.split("; ") if x not in covered)
        out.status = RISK_ACCEPTED
        out.reason = att.describe() + (f"; {left}" if left else "")
    if out.status in (FAILED, TO_DO) and ended:
        out.acceptance_ended = "; ".join(ended)
        out.reason = "; ".join(x for x in (out.reason, out.acceptance_ended) if x)
    return out


def _not_attested(att: Attestation | None) -> str:
    if att is not None and att.status == ATTEST_ACCEPTED_RISK:
        return "not attested done"
    if att is not None and att.status == ATTEST_NOT_DONE:
        who = f" by {att.by}" if att.by else ""
        return f"attested not done{who}" + (f" on {att.date}" if att.date else "")
    return "not attested yet (--attest-template)"


def completion(product: Product, checks: list[ProdCheck], guidelines: list[str],
               evidence: list[Evidence], attestations: Attestations | None = None) -> Completion:
    att = attestations.entries if attestations else {}
    accepted = attestations.findings if attestations else {}
    today = attestations.today if attestations else date.today()

    def component_hint(cid: str) -> str:
        comp = product.component(cid)
        ports = ", ".join(str(p) for p in comp.ports) if comp and comp.ports else "its port"
        name = comp.name if comp else cid
        return (f"scan the {name} ({ports}, plus any offset) with --product {product.id}:{cid} "
                "--json, and pass that report with --with")

    rows = [check_status(c, evidence, att.get(c.id), component_hint, accepted, today)
            for c in checks]
    notes = list(attestations.notes) if attestations else []
    return Completion(product.id, product.name, product.reviewed, list(guidelines), rows, notes,
                      scanned=frozenset(e.label for e in evidence if e.scanned),
                      not_applicable=tuple(dict.fromkeys(
                          fid for e in evidence for fid in e.not_applicable)))
