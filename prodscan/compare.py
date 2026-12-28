"""prodscan's part of --compare: the production-setup checks whose status changed
since the baseline's report (tlsscan.compare compares the findings)."""

from __future__ import annotations

import html
from dataclasses import dataclass, field

from tlsscan.extension import HtmlContext, TextContext
from tlsscan.report import html_tag
from tlsscan.text import clean_server_text

from .completion import Completion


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
        paint = {"progress": st.green, "regress": st.red, "changed": st.orange}
        for ch in self.changes:
            arrow = f"{self._label(ch.before)} → {self._label(ch.after)}"
            ctx.write(f"  {paint[ch.kind](f'check {ch.kind:<10}')}{ch.title}  "
                      + st.dim(f"({ch.id}: {arrow})"))

    def render_html(self, ctx: HtmlContext) -> None:
        e = html.escape
        if not self.changes:
            ctx.write("<p>Production setup: no check changed status.</p>")
            return
        colour = {"progress": "green", "regress": "red", "changed": "orange"}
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


def compare_checks(baseline: dict, comp: Completion, warnings: list[str]) -> list[CheckChange]:
    """The production-setup checks whose status differs from the baseline's
    prod_setup.checks. A check the baseline did not have counts as changed."""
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
