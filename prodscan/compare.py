"""prodscan's part of --compare: the production-setup checks whose status changed
since the baseline's report (tlsscan.compare compares the findings).

A check that failed now, and only through findings that tlsscan.compare lists as
new checks (red or orange from something the baseline could not see, such as a
deployment.toml review it did not have), did not regress: its kind is
"new-evidence". The problem may well predate the baseline. The targets of a fleet
system share one completion: their check changes are judged with all their
comparisons together (finding_changes)."""

from __future__ import annotations

import html
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from tlsscan.extension import HtmlContext, TextContext
from tlsscan.findings import Severity
from tlsscan.report import html_tag
from tlsscan.text import clean_server_text

from .completion import FAILED, THIS_SCAN, CheckStatus, Completion

if TYPE_CHECKING:
    from tlsscan.compare import Comparison


@dataclass
class CheckChange:
    """A production-setup check whose status changed since the baseline."""
    id: str
    title: str
    before: str | None  # status in the baseline, None if it had no such check
    after: str
    kind: str           # "progress", "regress", "new-evidence" or "changed"

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "before": self.before,
                "after": self.after, "kind": self.kind}


@dataclass
class CheckChanges:
    """The comparison's production-setup part (an ExtensionChanges)."""
    changes: list[CheckChange] = field(default_factory=list)
    labels: dict[str, str] = field(default_factory=dict)   # status -> how it is shown

    def to_dict(self) -> dict:
        return {"prod_checks": [c.to_dict() for c in self.changes]}

    def _label(self, status: str | None) -> str:
        return self.labels.get(status, status) if status else "not listed"

    def render_text(self, ctx: TextContext) -> None:
        st = ctx.style
        if not self.changes:
            ctx.write(st.dim("  production setup: no check changed status"))
            return
        paint = {"progress": st.green, "regress": st.red, "new-evidence": st.orange,
                 "changed": st.orange}
        for ch in self.changes:
            arrow = f"{self._label(ch.before)} → {self._label(ch.after)}"
            ctx.write(f"  {paint[ch.kind](f'check {ch.kind:<13}')}{ch.title}  "
                      + st.dim(f"({ch.id}: {arrow})"))

    def render_html(self, ctx: HtmlContext) -> None:
        e = html.escape
        if not self.changes:
            ctx.write("<p>Production setup: no check changed status.</p>")
            return
        colour = {"progress": "green", "regress": "red", "new-evidence": "orange",
                  "changed": "orange"}
        ctx.write("<h4>Production setup</h4><table><tr><th>Change</th><th>Check</th>"
                  "<th>Before</th><th>Now</th></tr>")
        for ch in self.changes:
            ctx.write(f"<tr><td>{html_tag(colour[ch.kind], ch.kind)}</td><td>{e(ch.title)}</td>"
                      f"<td>{e(self._label(ch.before))}</td><td>{e(self._label(ch.after))}"
                      "</td></tr>")
        ctx.write("</table>")


# Production-setup check statuses, from least to most done. A check that went up
# made progress; down, it regressed.
_DONE_RANK = {"failed": 0, "to-do": 1, "attested": 2, "verified-attested": 3, "verified": 3,
              "not-applicable": 3}


def finding_changes(cmps: Iterable[Comparison]) -> tuple[set[str], set[str]]:
    """The ids of the findings listed as new checks, and of those listed as worse,
    in any of these comparisons (those of the scans that a completion is built from)."""
    new_checks: set[str] = set()
    worse: set[str] = set()
    for cmp in cmps:
        new_checks.update(c.id for c in cmp.new_checks)
        worse.update(c.id for c in cmp.worse)
    return new_checks, worse


def compare_checks(baseline: dict, comp: Completion, warnings: list[str],
                   new_checks: set[str], worse: set[str]) -> list[CheckChange]:
    """The production-setup checks whose status differs from the baseline's
    prod_setup.checks, given the ids of the findings that the comparison of the
    findings lists as new checks and as worse (finding_changes). Problems with the
    baseline go to `warnings`. A check the baseline did not have counts as changed."""
    prod = baseline.get("prod_setup")
    if not isinstance(prod, dict) or not isinstance(prod.get("checks"), list):
        warnings.append("the baseline has no production-setup report: check statuses "
                        "are not compared")
        return []
    if prod.get("product") != comp.product_id:
        other = clean_server_text(str(prod.get("product")))  # the baseline may be hand-edited
        warnings.append(f"the baseline's production-setup report is for "
                        f"{other}, not {comp.product_id}: check statuses "
                        "are not compared")
        return []
    rows = [c for c in prod["checks"] if isinstance(c, dict) and isinstance(c.get("id"), str)
            and c.get("status") in _DONE_RANK]
    before = {c["id"]: c["status"] for c in rows}
    # The findings each check of the baseline had measured from another report (--with),
    # which the comparison of the findings did not see
    elsewhere = {c["id"]: _measured_elsewhere(c) for c in rows}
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
            kind = "new-evidence" if _failed_on_new_evidence(
                cs, new_checks, worse | elsewhere.get(cs.check.id, set())) else "regress"
        else:
            kind = "changed"
        out.append(CheckChange(cs.check.id, cs.check.title, then, now, kind))
    order = {"regress": 0, "new-evidence": 1, "changed": 2, "progress": 3}
    out.sort(key=lambda c: order[c.kind])
    return out


def _measured_elsewhere(check: dict) -> set[str]:
    """The ids of the findings that the baseline's `check` took from a report other
    than its own scan (`from` neither "this scan" nor absent). The baseline is a file
    the user passes in: any other shape counts as nothing measured."""
    rows = check.get("verified_by")
    if not isinstance(rows, list):
        return set()
    return {m["id"] for m in rows if isinstance(m, dict) and isinstance(m.get("id"), str)
            and m.get("severity") is not None and m.get("from") not in (None, THIS_SCAN)}


def _failed_on_new_evidence(cs: CheckStatus, new_checks: set[str], worse: set[str]) -> bool:
    """Whether `cs` failed only through this scan's findings that are new checks in
    the comparison. A finding that a report passed with --with also has at its worst,
    or that the baseline measured through such a report (in `worse` here), was not
    compared: it counts as a regression, as does any check that went down without
    failing."""
    bad = [m for m in cs.measured if m.severity is not None and m.severity > Severity.OK]
    return cs.status == FAILED and bool(bad) and all(
        set(m.sources) == {THIS_SCAN} and m.finding in new_checks and m.finding not in worse
        for m in bad)
