"""How a tool built on tlsscan adds its own checks to tlsscan's scan results and
reports (prodscan does, for production-setup audits).

The tool attaches an object with this interface to `ScanResult.extensions`, under
its `name`, before calling `findings.evaluate`. tlsscan then:

- runs its `rules` with tlsscan's own, and adds its `unknowns`;
- counts its `finding_ids` and `finding_sections` in the JSON report's `checks` and
  in `--compare`, and adds the result of its `compare` to the comparison;
- adds its `to_json` block to the JSON report under `name`, and its text and HTML
  sections after the unknowns, before "How to fix". `css` is added to the HTML
  report's style sheet. The reports' headers name the extension's `tool` (with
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
    from .findings import Finding, Unknown
    from .scanner import ScanResult

Rule = Callable[["ScanResult"], "Finding | None"]


@dataclass
class TextContext:
    """What a text section needs from the report it is part of."""
    style: object                       # report.Style: bold, dim, red, orange, green, sev, on
    write: Callable[[str], None]        # add one line
    wrap: Callable[[str, str], None]    # add a paragraph, wrapped, each line indented
    fix_numbers: Mapping[tuple[str, str], int]   # ProductFix.key() -> its "#n" in the report
    findings: Mapping[str, Finding]     # the report's findings, by id
    brief: bool = False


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

    def render_text(self, ctx: TextContext) -> None: ...

    def render_html(self, ctx: HtmlContext) -> None: ...


class Extension(Protocol):
    name: str                                 # its key in the JSON report
    tool: tuple[str, str]                     # the tool's name and version, for headers
    title: str                                # the HTML report's title, e.g. "TLS report"
    finding_ids: frozenset[str]               # the ids its rules can raise
    finding_sections: Mapping[str, set[str]]  # id -> the sections that evaluate it
    rules: Sequence[Rule]
    css: str                                  # added to the HTML style sheet

    def unknowns(self, r: ScanResult) -> list[Unknown]: ...

    def to_json(self, r: ScanResult, findings: Sequence[Finding]) -> dict: ...

    def render_text(self, r: ScanResult, ctx: TextContext) -> None: ...

    def render_html(self, r: ScanResult, ctx: HtmlContext) -> None: ...

    def compare(self, baseline: dict, warnings: list[str]) -> ExtensionChanges | None:
        """Its part of the comparison with an earlier JSON report (None: nothing to
        say). Problems with the baseline go to `warnings`."""
