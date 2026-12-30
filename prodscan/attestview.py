"""A readable HTML page of an attestation file (--attest-html), for the people who
review or approve it without reading TOML: the accepted risks with their terms, the
answers check by check, and the manual checks the file does not answer yet.

The file was loaded and validated first (completion.load_attestations): every value
shown here was cleaned then, and the page escapes it again for HTML."""

from __future__ import annotations

import html
from datetime import date

from tlsscan.report import CSS as TLS_CSS
from tlsscan.report import html_tag, md

from . import __version__
from .completion import (
    ATTEST_ACCEPTED_RISK,
    ATTEST_DONE,
    ATTEST_NOT_APPLICABLE,
    ATTEST_NOT_DONE,
    Attestations,
)
from .kb import PROD_SECTIONS, ProdCheck, Product
from .report import CSS as PROD_CSS

EXPIRING_DAYS = 30   # an acceptance this close to its end is flagged

_STATUS = {ATTEST_DONE: ("green", "done"), ATTEST_NOT_APPLICABLE: ("none", "not applicable"),
           ATTEST_NOT_DONE: ("none", "not done"),
           ATTEST_ACCEPTED_RISK: ("orange", "risk accepted")}

CSS = """
.term{white-space:nowrap}
td.reason{max-width:340px}
"""


def _term(expires: date | None, today: date) -> str:
    """The acceptance's end, with how far off it is: expired, ending soon, or held."""
    if expires is None:
        return ""
    left = (expires - today).days
    if left < 0:
        tag = html_tag("red", f"expired {-left} day{'s' if left != -1 else ''} ago")
    elif left <= EXPIRING_DAYS:
        tag = html_tag("orange", f"{left} day{'s' if left != 1 else ''} left")
    else:
        tag = html_tag("green", f"{left} days left")
    return f"<span class='term'>{expires.isoformat()}</span><br>{tag}"


def render_attestations_html(product: Product, checks: list[ProdCheck],
                             att: Attestations) -> str:
    e = html.escape
    today = att.today
    parts: list[str] = []
    p = parts.append
    by_id = {c.id: c for c in checks}
    manual = [c for c in checks if c.manual]
    answered = {cid: a for cid, a in att.entries.items() if cid in by_id}
    open_ = [c for c in manual
             if c.id not in answered or answered[c.id].status == ATTEST_NOT_DONE]
    counts = {s: sum(a.status == s for a in answered.values()) for s in _STATUS}

    p("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    p("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    p(f"<title>Attestations: {e(product.name)}</title>"
      f"<style>{TLS_CSS}{PROD_CSS}{CSS}</style></head><body><main>")
    p(f"<header><h1>Attestations: {e(product.name)}</h1>"
      f"<div class='meta'>File {e(att.path)} · product <code>{e(product.id)}</code> · "
      f"read {today.isoformat()} · prodscan {e(__version__)}</div></header>")

    n_risks = len(att.findings) + counts[ATTEST_ACCEPTED_RISK]
    p("<section class='verdict'><div class='counts'>"
      f"<span><i class='dot green'></i>{counts[ATTEST_DONE]} done</span>"
      f"<span><i class='dot grey'></i>{counts[ATTEST_NOT_APPLICABLE]} not applicable</span>"
      f"<span><i class='dot orange'></i>{n_risks} risk{'s' if n_risks != 1 else ''} "
      "accepted</span>"
      f"<span><i class='dot red'></i>{len(open_)} of {len(manual)} manual checks open</span>"
      "</div></section>")
    p("<p class='note'>This page shows what the file says. A scan measures what it can: "
      "a measurement always beats an attestation, and only a scan's report says whether a "
      "check is verified.</p>")

    risks = sorted(att.findings.values(), key=lambda a: a.expires)
    checks_at_risk = sorted((a for a in answered.values() if a.status == ATTEST_ACCEPTED_RISK),
                            key=lambda a: a.expires or date.max)
    p("<h2 class='orange'>Accepted risks</h2>")
    if not risks and not checks_at_risk:
        p("<p>None.</p>")
    else:
        p("<table><tr><th>Accepted</th><th>Severity</th><th>By</th><th>Date</th>"
          "<th>Until</th><th>Reason</th><th>Ticket</th></tr>")
        for a in risks:
            p(f"<tr><td>Finding <code class='fid'>{e(a.finding)}</code><br>"
              f"<small><code>[findings.\"{e(a.finding)}\"]</code></small></td>"
              f"<td>up to {html_tag(a.severity.colour, a.severity.colour)}</td>"
              f"<td>{e(a.by)}</td><td>{a.date.isoformat()}</td>"
              f"<td>{_term(a.expires, today)}</td><td class='reason'>{e(a.reason)}</td>"
              f"<td>{e(a.ticket)}</td></tr>")
        for a in checks_at_risk:
            c = by_id[a.check]
            p(f"<tr><td>{e(c.title)}<br><code class='fid'>{e(c.id)}</code></td>"
              "<td><small>what is not measured</small></td>"
              f"<td>{e(a.by)}</td><td>{a.date.isoformat() if a.date else ''}</td>"
              f"<td>{_term(a.expires, today)}</td><td class='reason'>{e(a.reason)}</td>"
              f"<td>{e(a.ticket)}</td></tr>")
        p("</table>")

    p("<h2>Answers</h2>")
    for section in PROD_SECTIONS:
        rows = [c for c in checks if c.section == section and c.id in answered
                and answered[c.id].status != ATTEST_NOT_DONE]
        if not rows:
            continue
        p(f"<details open><summary>{e(section)} <small>{len(rows)}</small></summary>"
          "<table class='checklist'><tr><th>Check</th><th>Status</th><th>By</th>"
          "<th>Date</th><th>Note</th></tr>")
        for c in rows:
            a = answered[c.id]
            colour, label = _STATUS[a.status]
            note = a.note or (a.reason if a.status == ATTEST_ACCEPTED_RISK else "")
            p(f"<tr><td><a href='{e(c.source, quote=True)}' rel='noopener noreferrer'>"
              f"{e(c.title)}</a><br><code class='fid'>{e(c.id)}</code></td>"
              f"<td>{html_tag(colour, label)}</td><td>{e(a.by)}</td>"
              f"<td>{a.date.isoformat() if a.date else ''}</td><td>{e(note)}</td></tr>")
        p("</table></details>")
    if all(a.status == ATTEST_NOT_DONE for a in answered.values()):
        p("<p>The file answers no check yet.</p>")

    p(f"<h2 class='red'>Open <small>{len(open_)}</small></h2>")
    if not open_:
        p("<p>Every manual check is answered.</p>")
    for c in open_:
        p(f"<div class='card grey'><h3>{e(c.title)} <small>{e(c.section)}</small> "
          f"<code class='fid'>{e(c.id)}</code></h3>"
          f"<p class='cmd'><b>Check:</b>{md(c.manual)}</p>"
          + (f"<p class='cmd'><b>VM:</b>{md(c.vm)}</p>" if c.vm else "")
          + (f"<p class='cmd'><b>Kubernetes:</b>{md(c.k8s)}</p>" if c.k8s else "")
          + (f"<p class='cmd'><b>Applies only if</b>{md(c.applies_if)}</p>"
             if c.applies_if else "")
          + f"<p class='hint'>Answer it in <code>[checks.\"{e(c.id)}\"]</code></p>"
          f"<p class='src'>Guideline: <a href='{e(c.source, quote=True)}' "
          f"rel='noopener noreferrer'>{e(c.source)}</a></p></div>")

    for note in att.notes:
        p(f"<p class='note'>{e(note)}</p>")
    p("<footer>Generated by prodscan from the attestation file. Edit the file, not this "
      "page.</footer></main></body></html>")
    return "".join(parts)
