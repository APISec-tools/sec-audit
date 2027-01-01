"""The extension prodscan attaches to a tlsscan scan result (see tlsscan/extension.py):
the probes' results and the configuration review its rules read, and the completion
report its report sections show."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from tlsscan.compare import Comparison
from tlsscan.extension import HtmlContext, SummaryContext
from tlsscan.findings import Finding, Unknown
from tlsscan.scanner import ScanResult

from . import __version__
from .compare import CheckChanges, compare_checks, finding_changes
from .completion import THIS_SCAN, Completion
from .configreview import ConfigReview
from .findings import (
    NAME,
    PROD_FINDING_IDS,
    PROD_FINDING_INPUTS,
    PROD_FINDING_SECTIONS,
    PROD_RULES,
    prod_unknowns,
)
from .prodsetup import ProdSetupResult
from .report import (
    CSS,
    STATUS_LABEL,
    prod_finding_html,
    prod_html,
    prod_json,
    prod_nav,
    prod_overview,
    prod_summary,
)


@dataclass
class ProdSetupExtension:
    """What prodscan adds to one scan result. `completion` is set after the findings
    are evaluated (it is built from them); the reports and --compare need it."""
    prod: ProdSetupResult | None = None      # the network probes ("prodsetup" section)
    config: ConfigReview | None = None       # the deployment.toml review ("config" section)
    completion: Completion | None = None
    # For a result recomputed from an earlier report (--from), which has no probes or
    # review to read them from: whether that scan ran from outside the DMZ, and its
    # notes on the probes and the review (cleaned)
    outside: bool = False
    earlier_notes: list[str] = field(default_factory=list)
    # The label of this result's own scan in the completion: "this scan", or in a fleet
    # run the target's URL (its targets share one completion)
    this_scan: str = THIS_SCAN

    name: str = NAME
    tool: tuple[str, str] = ("prodscan", __version__)
    title: str = "Production setup report"
    finding_ids: frozenset[str] = PROD_FINDING_IDS
    finding_sections: dict[str, set[str]] = field(
        default_factory=lambda: dict(PROD_FINDING_SECTIONS))
    finding_inputs: dict[str, set[str]] = field(
        default_factory=lambda: dict(PROD_FINDING_INPUTS))
    rules: Sequence = tuple(PROD_RULES)
    css: str = CSS

    def unknowns(self, r: ScanResult) -> list[Unknown]:
        return prod_unknowns(r)

    def to_json(self, r: ScanResult, findings: Sequence[Finding]) -> dict | None:
        return prod_json(self, self.completion) if self.completion is not None else None

    def render_html(self, r: ScanResult, ctx: HtmlContext) -> None:
        if self.completion is not None:
            prod_html(self, self.completion, ctx)

    def render_overview(self, r: ScanResult, ctx: HtmlContext) -> None:
        if self.completion is not None:
            prod_overview(self, self.completion, ctx)

    def html_nav(self, r: ScanResult) -> list[tuple[str, str]]:
        return prod_nav(self.completion) if self.completion is not None else []

    def finding_html(self, r: ScanResult, f: Finding, ctx: HtmlContext) -> str:
        return (prod_finding_html(self.completion, f.id, self.this_scan)
                if self.completion is not None else "")

    def render_summary(self, r: ScanResult, ctx: SummaryContext) -> None:
        if self.completion is not None:
            prod_summary(self, self.completion, ctx)

    def compare(self, baseline: dict, cmp: Comparison) -> CheckChanges | None:
        if self.completion is None:
            return None
        return CheckChanges(compare_checks(baseline, self.completion, cmp.warnings,
                                           *finding_changes([cmp])), STATUS_LABEL)


def attach(r: ScanResult) -> ProdSetupExtension:
    """The result's prodscan extension, attached on first use."""
    ext = r.extensions.get(NAME)
    if ext is None:
        ext = r.extensions[NAME] = ProdSetupExtension()
    return ext
