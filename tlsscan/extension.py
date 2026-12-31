"""How a tool built on tlsscan adds its own checks to tlsscan's scan results and
reports (prodscan does, for production-setup audits).

The tool attaches an object with this interface to `ScanResult.extensions`, under
its `name`, before calling `findings.evaluate`. tlsscan then:

- runs its `rules` with tlsscan's own, and adds its `unknowns`;
- counts its `finding_ids` and `finding_sections` in the JSON report's `checks` and
  in `--compare`, and adds the result of its `compare` to the comparison. A finding
  in its `finding_inputs` is built from several sections: `--compare` judges it again
  by running its `rules` on the result with only the sections the baseline ran, so
  the rules must read only the sections in `ScanResult.sections`;
- adds its `to_json` block to the JSON report under `name`, and its HTML section
  after the unknowns, before "How to fix", with its `html_nav` entries in the
  report's navigation bar and its `render_overview` under the verdict. Its `render_summary` adds a few lines to
  the end-of-run summary (report.render_summary), after the findings'. `css` is
  added to the HTML report's style sheet. The reports' headers name the extension's `tool` (with
  tlsscan's version beside it) and its `title`.

tlsscan knows nothing about such tools: it imports none of them, and a scan result
without extensions is reported exactly as before. The section names the extension
adds to `ScanResult.sections` must not be tlsscan's own (scanner.SECTIONS).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from .compare import Comparison
    from .findings import Finding, Unknown
    from .scanner import ScanResult

Rule = Callable[["ScanResult"], "Finding | None"]


@dataclass
class SummaryContext:
    """What an extension's part of the end-of-run summary needs."""
    style: object                       # report.Style: bold, dim, red, orange, green, sev, on
    write: Callable[[str], None]        # add one line
    wrap: Callable[[str, str], None]    # add a paragraph, wrapped, each line indented
    findings: Mapping[str, Finding]     # the run's findings, by id


@dataclass
class HtmlContext:
    """What an HTML section needs from the report it is part of. Everything written
    must be escaped by the extension."""
    write: Callable[[str], None]
    fix_numbers: Mapping[tuple[str, str], int]
    findings: Mapping[str, Finding]


class ExtensionChanges(Protocol):
    """An extension's part of `--compare`."""

    def to_dict(self) -> dict:
        """Keys merged into the JSON report's `comparison` object."""

    def render_summary(self, ctx: SummaryContext) -> None:
        """Its lines of the summary's comparison block."""

    def render_html(self, ctx: HtmlContext) -> None: ...


class Extension(Protocol):
    name: str                                 # its key in the JSON report
    tool: tuple[str, str]                     # the tool's name and version, for headers
    title: str                                # the HTML report's title, e.g. "TLS report"
    finding_ids: frozenset[str]               # the ids its rules can raise
    finding_sections: Mapping[str, set[str]]  # id -> the sections that evaluate it
    # id -> the sections it is built from, for an id that merges several of them
    # (see findings.FINDING_INPUTS)
    finding_inputs: Mapping[str, set[str]]
    rules: Sequence[Rule]
    css: str                                  # added to the HTML style sheet

    def unknowns(self, r: ScanResult) -> list[Unknown]: ...

    def to_json(self, r: ScanResult, findings: Sequence[Finding]) -> dict: ...

    def render_html(self, r: ScanResult, ctx: HtmlContext) -> None: ...

    def render_overview(self, r: ScanResult, ctx: HtmlContext) -> None:
        """Its part of the HTML report's summary, right under the verdict: short, its
        counts linked to the parts of its section that they count."""

    def render_summary(self, r: ScanResult, ctx: SummaryContext) -> None:
        """Its lines of the end-of-run summary: short, the full story is in the reports."""

    def html_nav(self, r: ScanResult) -> list[tuple[str, str]]:
        """Its entries in the HTML report's navigation bar: (anchor, label), the anchors
        being ids its render_html writes. The bar sets them apart from tlsscan's."""

    def finding_html(self, r: ScanResult, f: Finding, ctx: HtmlContext) -> str:
        """HTML to add at the end of a red, orange or accepted finding's card (what
        the extension ties to it, linked to its section), or ''. Escaped by the
        extension."""

    def compare(self, baseline: dict, cmp: Comparison) -> ExtensionChanges | None:
        """Its part of the comparison with an earlier JSON report (None: nothing to
        say). `cmp` is the comparison of the findings, complete but for the
        extensions' parts; problems with the baseline go to `cmp.warnings`."""
