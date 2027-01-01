"""prodscan's sections of tlsscan's reports: the completion report against the
product's production checklist, and what the probes and the configuration review
saw. tlsscan's renderers call these through the extension (extension.py), after
the unknowns and before "How to fix"."""

from __future__ import annotations

import html

from tlsscan.extension import HtmlContext, SummaryContext
from tlsscan.findings import Severity
from tlsscan.report import html_tag, mark, md, web_link

from .completion import (
    ATTESTED,
    FAILED,
    NOT_APPLICABLE,
    NOT_APPLICABLE_SETUP,
    RISK_ACCEPTED,
    THIS_SCAN,
    TO_DO,
    VERIFIED,
    VERIFIED_ATTESTED,
    CheckStatus,
    Completion,
)
from .kb import PROD_SECTIONS

# Added to the HTML report's style sheet: the progress bars, the groups of checks
# and the commands of the to-do cards
CSS = """
.bar{display:flex;height:8px;min-width:120px;border-radius:4px;overflow:hidden;background:#e9e9ee}
.bar i{display:block}.bar i+i{box-shadow:inset 1px 0 #fff}.bar i.done{background:var(--green)}
.bar i.failed,.legend i.failed{background:repeating-linear-gradient(135deg,var(--red) 0 2px,#f2c4c4 2px 4px)}
.bar i.accepted,.legend i.accepted{background:repeating-linear-gradient(90deg,var(--grey) 0 2px,#d5d5d9 2px 4px)}
.bar i.attested{background:#8ccfc6}
.legend{font-size:12px;color:var(--muted);margin:-8px 0 12px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin:0 4px 0 10px;
vertical-align:-1px}.legend i:first-child{margin-left:0}
.legend i.done{background:var(--green)}.legend i.attested{background:#8ccfc6}
.card .cmd{font-size:13px;margin-top:6px}.card .cmd b{margin-right:4px}
h3.group{font-size:17px;margin:22px 0 4px;padding-bottom:4px;border-bottom:1px solid var(--line)}
h3.group small,h4 small{color:var(--muted);font-weight:400}
table.prod-summary a.count{font-weight:600}
"""

# RISK_ACCEPTED reads as tlsscan's group of accepted findings does: "accepted risk"
STATUS_LABEL = {FAILED: "failed", TO_DO: "to do", RISK_ACCEPTED: "accepted risk",
                ATTESTED: "attested",
                VERIFIED_ATTESTED: "verified + attested", VERIFIED: "verified",
                NOT_APPLICABLE_SETUP: "not applicable (setup)",
                NOT_APPLICABLE: "not applicable (attested)"}
_STATUS_COLOUR = {FAILED: "red", TO_DO: "none", RISK_ACCEPTED: "orange", ATTESTED: "green",
                  VERIFIED_ATTESTED: "green",
                  VERIFIED: "green", NOT_APPLICABLE_SETUP: "none", NOT_APPLICABLE: "none"}


def _iso(d) -> str | None:
    return d.isoformat() if d is not None else None


def _path_json(pp) -> dict:
    return {"path": pp.path, "name": pp.name, "roles": list(pp.roles), "status": pp.status,
            "code": pp.code, "location": pp.location, "csp": pp.csp,
            "frame_ancestors": pp.frame_ancestors, "frame_options": pp.frame_options,
            "cut_off": pp.cut_off, "error": pp.error}


def _port_json(pp) -> dict:
    return {"port": pp.port, "default_port": pp.default_port, "role": pp.role,
            "name": pp.name, "severity": pp.severity, "open": pp.open, "detail": pp.detail,
            "http_status": pp.http_status, "http_error": pp.http_error}


def _probes_json(ext) -> dict | None:
    pr = ext.prod
    if pr is None:
        return None
    cred = pr.credentials
    return {
        "offset": pr.offset, "offset_from": pr.offset_from, "offset_known": pr.offset_known,
        "scanned_port": pr.scanned_port, "paths_port": pr.paths_port,
        "certs": [{"port": c.port, "default_port": c.default_port, "name": c.name,
                   "subject": c.info.subject if c.info else None,
                   "sha256": c.info.sha256 if c.info else None,
                   "not_after": c.info.not_after.isoformat() if c.info else None,
                   "default_match": c.default_match, "error": c.error} for c in pr.certs],
        "plain_http": [_port_json(x) for x in pr.plain_http],
        "internal_ports": [_port_json(x) for x in pr.internal_ports],
        "admin_paths": [_path_json(x) for x in pr.admin_paths],
        "portal_paths": [_path_json(x) for x in pr.portal_paths],
        "credentials": {"path": cred.path, "username": cred.username, "status": cred.status,
                        "code": cred.code, "accepted": cred.accepted, "error": cred.error}
        if cred is not None else None,
        "notes": pr.notes,
    }


def _own(m, this: str) -> bool:
    """Whether the report of the scan labelled `this` measured `m` at its worst."""
    return this in m.sources or m.source == this


def _source(m, this: str) -> str | None:
    """Where `m` was measured, as the report of the scan labelled `this` says it: "this
    scan" for its own, else the other scan's or report's label."""
    return THIS_SCAN if _own(m, this) else m.source


def _check_json(cs: CheckStatus, this: str = THIS_SCAN,
                scanned: frozenset[str] = frozenset({THIS_SCAN})) -> dict:
    c, a = cs.check, cs.attestation
    return {
        "id": c.id, "section": c.section, "title": c.title, "status": cs.status,
        "reason": cs.reason, "conflict": cs.conflict or None, "component": c.component,
        "verified_by": [{"id": m.finding,
                         "severity": m.severity.colour if m.severity is not None else None,
                         "from": _source(m, this),
                         "this_run": m.source is not None and m.source in scanned,
                         "not_applicable": m.not_applicable or None}
                        for m in cs.measured],
        "attestation": {"status": a.status, "by": a.by or None, "date": _iso(a.date),
                        "note": a.note or None, "expires": _iso(a.expires),
                        "reason": a.reason or None, "ticket": a.ticket or None}
        if a is not None else None,
        "accepted_findings": {fid: acc.to_dict() for fid, acc in cs.acceptances.items()},
        "acceptance_ended": cs.acceptance_ended or None,
        "manual": c.manual or None, "vm": c.vm or None, "k8s": c.k8s or None,
        "applies_if": c.applies_if or None, "source": c.source,
    }


def prod_json(ext, comp: Completion) -> dict:
    cfg = ext.config
    return {
        "product": comp.product_id, "name": comp.product_name, "reviewed": comp.reviewed,
        "guidelines": comp.guidelines, "deployment": comp.deployment,
        "outside": ext.prod.outside if ext.prod is not None else ext.outside,
        "probes": _probes_json(ext),
        "config": {"path": cfg.path, "rules": cfg.rules, "modified": _iso(cfg.modified),
                   "offset": cfg.offset, "error": cfg.error, "notes": cfg.notes}
        if cfg is not None else None,
        "summary": comp.summary(),
        "checks": [_check_json(cs, ext.this_scan, comp.scanned) for cs in comp.checks],
        "notes": comp.notes,
        # A recomputed report's notes from the scan it was recomputed from (--from)
        "earlier_notes": ext.earlier_notes,
    }


def _prod_notes(ext, comp: Completion) -> list[str]:
    """What the reader needs to trust the production-setup numbers: where the port
    offset came from, how old the configuration copy is, attestation-file notes."""
    out = list(ext.earlier_notes)
    if ext.prod is not None:
        out += ext.prod.notes
    if ext.config is not None:
        age = (f", modified {ext.config.modified:%Y-%m-%d}" if ext.config.modified else "")
        out.append(f"configuration reviewed: {ext.config.path}{age}")
        out += ext.config.notes
    return out + comp.notes


def _table_summary(comp: Completion, ctx: SummaryContext) -> None:
    """The completion per section: measured, attested, failed, to do, accepted, not
    applicable (measured on this setup, then attested), total, and the share done
    (measured or attested)."""
    w, st = ctx.write, ctx.style
    summary = comp.summary()
    w(st.dim(f"  {'section':<10}{'measured':>9}{'attested':>10}{'failed':>8}{'to do':>7}"
             f"{'accepted':>10}{'n/a setup':>11}{'n/a attested':>14}{'total':>7}  done"))
    for section in (*PROD_SECTIONS, "total"):
        c = summary[section]
        if not c["total"] and not c[NOT_APPLICABLE] and not c[NOT_APPLICABLE_SETUP]:
            continue
        pct = f"  {round(100 * c['done'] / c['total'])}%" if c["total"] else ""
        row = (f"  {section:<10}{c['measured']:>9}{c[ATTESTED]:>10}{c[FAILED]:>8}"
               f"{c[TO_DO]:>7}{c[RISK_ACCEPTED]:>10}{c[NOT_APPLICABLE_SETUP]:>11}"
               f"{c[NOT_APPLICABLE]:>14}{c['total']:>7}")
        w((st.bold(row) if section == "total" else row) + st.dim(pct))


def na_findings_note(comp: Completion) -> list[tuple[str, list[CheckStatus]]] | None:
    """What the summary says of the findings measured not applicable, which the table
    (of checks) counts only when every finding of a check is: (text, checks) parts,
    each text naming findings and the checks behind them. None when there are none."""
    by_check = comp.not_applicable_by_check()
    if not by_check:
        return None
    parts: list[tuple[str, list[CheckStatus]]] = []
    behind: dict[tuple[str, ...], list[str]] = {}
    for fid, checks in by_check:
        behind.setdefault(tuple(cs.check.id for cs in checks), []).append(fid)
    for ids, fids in behind.items():
        checks = [cs for cs in comp.checks if cs.check.id in ids]
        parts.append((", ".join(fids), checks))
    return parts


def _na_note_text(comp: Completion, link, esc=str) -> str | None:
    """The note under the summary table. `link(cs)` shows a check and `esc` the rest
    (text, or HTML-escaped)."""
    parts = na_findings_note(comp)
    if parts is None:
        return None
    n = len(comp.not_applicable)
    said = []
    for fids, checks in parts:
        if not checks:
            said.append(esc(f"{fids}: behind no check of {comp.product_name}"))
        else:
            said.append(esc(f"{fids}: behind ") + ", ".join(
                f"{link(cs)} ({STATUS_LABEL[cs.status]})" for cs in checks))
    return (f"{n} finding{'s' if n != 1 else ''} had nothing to judge on this setup "
            f"(not applicable, measured): " + "; ".join(said) + ". The table counts "
            "checks: N/A setup is a check none of whose findings applies.")


def _accepted_until(cs: CheckStatus) -> str:
    """The first day an accepted-risk check's acceptances run out."""
    days = [a.expires for a in cs.acceptances.values()]
    if cs.attestation is not None and cs.attestation.expires is not None:
        days.append(cs.attestation.expires)
    return min(days).isoformat() if days else "?"


def prod_summary(ext, comp: Completion, ctx: SummaryContext) -> None:
    """The production setup in the end-of-run summary: the completion table, the
    failed and accepted checks by title, and how many are left to do."""
    w, st = ctx.write, ctx.style
    w("")
    w(st.bold(f"PRODUCTION SETUP: {comp.product_name.upper()}"))
    _table_summary(comp, ctx)
    for cs in comp.with_status(FAILED):
        w(f"  {st.red('✗') if st.on else '[failed]'} {cs.check.title}  "
          + st.dim(f"({cs.check.id})"))
    for cs in comp.with_status(RISK_ACCEPTED):
        w(f"  {'–' if st.on else '[accepted]'} {cs.check.title}  "
          + st.dim(f"({cs.check.id}: accepted risk until {_accepted_until(cs)})"))
    todo = len(comp.with_status(TO_DO))
    if todo:
        w(f"  {todo} check{'s' if todo != 1 else ''} to do: the report lists what each needs")
    na = _na_note_text(comp, lambda cs: cs.check.id)
    if na:
        ctx.wrap(na, "  ")
    for note in _prod_notes(ext, comp):
        ctx.wrap(note, "  ")


# The report's groups of checks, each with an anchor per section: prod-<group>-<section>.
# Done is split by evidence: measured by a scan (attested too, or not), or attested only. Accepted risks are
# neither: not fixed, and someone signed off. Not applicable is one list of two kinds:
# measured (the scan found nothing to judge on this setup) first, then attested.
_HTML_GROUPS = (("failed", "Failed", (FAILED,)), ("todo", "To do", (TO_DO,)),
                ("accepted", "Accepted risk", (RISK_ACCEPTED,)),
                ("measured", "Measured", (VERIFIED, VERIFIED_ATTESTED)),
                ("attested", "Attested", (ATTESTED,)),
                ("na", "Not applicable", (NOT_APPLICABLE_SETUP, NOT_APPLICABLE)))


def prod_nav(comp: Completion) -> list[tuple[str, str]]:
    """The production setup's entries in the report's navigation bar."""
    out = [("prod-setup", "Production checks")]
    for key, label, statuses in _HTML_GROUPS:
        n = len(comp.with_status(*statuses))
        if n:
            out.append((f"prod-{key}", f"{label} {n}"))
    return out


def prod_overview(ext, comp: Completion, ctx: HtmlContext) -> None:
    """The production setup at a glance, under the verdict: per section, how far it
    is, each count linked to the checks it counts."""
    p = ctx.write
    e = html.escape
    reviewed = f" · guidelines reviewed {e(comp.reviewed)}" if comp.reviewed else ""
    p(f"<h2 id='prod-summary'>Production setup <small>{e(comp.product_name)}{reviewed}"
      "</small></h2>")

    def cell(n: int, key: str, section: str) -> str:
        """A count, linked to its checks when there are any."""
        if not n:
            return f"<td>{n}</td>"
        anchor = f"prod-{key}" if section == "total" else f"prod-{key}-{section}"
        return f"<td><a class='count' href='#{anchor}'>{n}</a></td>"

    summary = comp.summary()
    p("<table class='prod-summary'><tr><th>Section</th><th>Progress</th><th>Measured</th>"
      "<th>Attested</th><th>Failed</th><th>To do</th><th>Accepted</th>"
      "<th title='measured: nothing to judge on this setup'>N/A setup</th>"
      "<th title='on the word of whoever attested it'>N/A attested</th><th>Total</th></tr>")
    for section in (*PROD_SECTIONS, "total"):
        c = summary[section]
        if not c["total"] and not c[NOT_APPLICABLE] and not c[NOT_APPLICABLE_SETUP]:
            continue

        def width(n: int) -> str:
            return f"{100 * n / c['total']:.1f}%" if c["total"] else "0%"
        done = round(100 * c["done"] / c["total"]) if c["total"] else 0
        bar = (f"<div class='bar' title='{done}% done: {c['measured']} measured, "
               f"{c[ATTESTED]} attested'>"
               f"<i class='done' style='width:{width(c['measured'])}'></i>"
               f"<i class='attested' style='width:{width(c[ATTESTED])}'></i>"
               f"<i class='failed' style='width:{width(c[FAILED])}'></i>"
               f"<i class='accepted' style='width:{width(c[RISK_ACCEPTED])}'></i></div>")
        name = f"<b>{e(section)}</b>" if section == "total" else e(section)
        p(f"<tr><td>{name}</td><td>{bar}</td>{cell(c['measured'], 'measured', section)}"
          f"{cell(c[ATTESTED], 'attested', section)}"
          f"{cell(c[FAILED], 'failed', section)}{cell(c[TO_DO], 'todo', section)}"
          f"{cell(c[RISK_ACCEPTED], 'accepted', section)}"
          f"{cell(c[NOT_APPLICABLE_SETUP], 'na', section)}"
          f"{cell(c[NOT_APPLICABLE], 'na', section)}<td>{c['total']}</td></tr>")
    p("</table><p class='legend'><i class='done'></i>measured by a scan "
      "<i class='attested'></i>attested only <i class='failed'></i>failed "
      "<i class='accepted'></i>accepted risk</p>")
    na = _na_note_text(comp, lambda cs: (
        f"<a href='#check-{e(cs.check.id, quote=True)}'>{e(cs.check.title)}</a> "
        f"<code class='fid'>{e(cs.check.id)}</code>"), e)
    if na:
        p(f"<p class='note'>{mark('none', '–')}{na}</p>")


def prod_html(ext, comp: Completion, ctx: HtmlContext) -> None:
    """The production setup's checks, by status then section: what the overview's
    counts link to."""
    p, by_id, number = ctx.write, ctx.findings, ctx.fix_numbers
    this = ext.this_scan if ext is not None else THIS_SCAN
    e = html.escape
    p(f"<h2 id='prod-setup'>Production setup checks <small>{e(comp.product_name)}</small></h2>")
    for url in comp.guidelines:
        p(f"<p class='src'>Guidelines: {web_link(url)}</p>")

    def source(cs: CheckStatus) -> str:
        return f"<p class='src'>Guideline: {web_link(cs.check.source)}</p>"

    def head(cs: CheckStatus, colour: str, shape: str) -> str:
        return (f"<div class='card {colour}' id='check-{e(cs.check.id, quote=True)}'>"
                f"<h3>{mark(shape)}{e(cs.check.title)} <code class='fid'>{e(cs.check.id)}</code></h3>")

    rows = comp.with_status(FAILED)
    if rows:
        p(f"<h3 class='group' id='prod-failed'>{mark('red')}Failed <small>{len(rows)}</small></h3>")
    for section in PROD_SECTIONS:
        mine = [cs for cs in rows if cs.check.section == section]
        if not mine:
            continue
        p(f"<h4 id='prod-failed-{section}'>{e(section)} <small>{len(mine)}</small></h4>")
        for cs in mine:
            p(head(cs, "red", "red"))
            items = _failed_items_html(cs, by_id, number, this)
            if items:
                p("<ul>" + "".join(f"<li>{x}</li>" for x in items) + "</ul>")
            if cs.conflict:
                p(f"<p>{html_tag('orange', 'conflict')} {e(cs.conflict)}</p>")
            if cs.acceptance_ended:
                p(f"<p>{html_tag('red', 'acceptance ended')} {e(cs.acceptance_ended)}</p>")
            p(f"<p class='hint'>{_file_hint(cs)}</p>")
            p(source(cs) + "</div>")

    rows = comp.with_status(TO_DO)
    if rows:
        p(f"<h3 class='group' id='prod-todo'>{mark('none')}To do <small>{len(rows)}</small></h3>")
    for section in PROD_SECTIONS:
        mine = [cs for cs in rows if cs.check.section == section]
        if not mine:
            continue
        p(f"<h4 id='prod-todo-{section}'>{e(section)} <small>{len(mine)}</small></h4>")
        for cs in mine:
            c = cs.check
            p(head(cs, "grey", "none"))
            if cs.reason:
                p(f"<p>{md(cs.reason)}</p>")
            if c.manual:
                p(f"<p class='cmd'><b>Check:</b>{md(c.manual)}</p>")
            if c.vm and comp.deployment != "k8s":
                p(f"<p class='cmd'><b>VM:</b>{md(c.vm)}</p>")
            if c.k8s and comp.deployment != "vm":
                p(f"<p class='cmd'><b>Kubernetes:</b>{md(c.k8s)}</p>")
            if c.applies_if:
                p(f"<p class='cmd'><b>Applies only if</b>{md(c.applies_if)}</p>")
            p(f"<p class='hint'>{_file_hint(cs)}</p>")
            p(source(cs) + "</div>")

    rows = comp.with_status(RISK_ACCEPTED)
    if rows:
        p(f"<h3 class='group' id='prod-accepted'>{mark('grey')}Accepted risk <small>{len(rows)}</small></h3>")
    for section in PROD_SECTIONS:
        mine = [cs for cs in rows if cs.check.section == section]
        if not mine:
            continue
        p(f"<h4 id='prod-accepted-{section}'>{e(section)} <small>{len(mine)}</small></h4>")
        for cs in mine:
            # Accepted through its findings: each linked to its card, with the
            # acceptance and the fixes; else the check itself was accepted
            items = _failed_items_html(cs, by_id, number, this)
            body = ("<ul>" + "".join(f"<li>{x}</li>" for x in items) + "</ul>" if items
                    else f"<p>{e(cs.reason)}</p>")
            p(head(cs, "grey", "grey") + body + source(cs) + "</div>")

    # Done, by evidence, then the checks that do not apply: one table per section
    for key, label, statuses in _HTML_GROUPS[3:]:
        rows = comp.with_status(*statuses)
        if not rows:
            continue
        shape = mark("none", "–") if key == "na" else mark("green")
        p(f"<h3 class='group' id='prod-{key}'>{shape}{label} <small>{len(rows)}</small></h3>")
        if key == "attested":
            p("<p class='note'>Done on the word of whoever attested them: no scan measures "
              "these.</p>")
        if key == "na":
            p("<p class='note'>Two kinds, each with its own count in the summary: "
              "<b>setup</b>, measured (the scan found nothing to judge here, such as CBC "
              "suites when TLS 1.2 is off), then <b>attested</b>, on the word of whoever "
              "attested it.</p>")
        for section in PROD_SECTIONS:
            mine = [cs for cs in rows if cs.check.section == section]
            mine.sort(key=lambda cs: statuses.index(cs.status))
            if not mine:
                continue
            p(f"<h4 id='prod-{key}-{section}'>{e(section)} <small>{len(mine)}</small></h4>"
              "<table><tr><th>Check</th><th>Status</th><th>Evidence</th></tr>")
            for cs in mine:
                a = cs.attestation
                evidence = []
                for m in cs.measured:
                    if m.severity is not None:
                        evidence.append(_finding_ref(m.finding, by_id, _source(m, this)))
                    elif m.not_applicable:  # tlsscan's card, when this scan measured it
                        ref = _finding_ref(m.finding, {m.finding: None} if _own(m, this)
                                           else {}, _source(m, this))
                        evidence.append(f"{ref} not applicable: {e(m.not_applicable)}")
                if a is not None:
                    who = ", ".join(x for x in (a.by, _iso(a.date)) if x)
                    evidence.append(f"attested by {e(who)}"
                                    + (f": {e(a.note)}" if a.note else ""))
                p(f"<tr id='check-{e(cs.check.id, quote=True)}'><td>{e(cs.check.title)}<br>"
                  f"<code class='fid'>{e(cs.check.id)}</code></td>"
                  f"<td>{html_tag(_STATUS_COLOUR[cs.status], STATUS_LABEL[cs.status])}</td>"
                  f"<td>{'<br>'.join(evidence)}</td></tr>")
            p("</table>")


def prod_finding_html(comp: Completion, fid: str, this: str = THIS_SCAN) -> str:
    """For a finding's card in the report of the scan labelled `this`: the guideline
    checks it measures, linked to their cards, with their status."""
    e = html.escape
    checks = [cs for cs in comp.checks
              if any(m.finding == fid and _own(m, this) for m in cs.measured)]
    if not checks:
        return ""
    label = "Guideline check" if len(checks) == 1 else "Guideline checks"
    return (f"<p class='hint'>{label}: " + ", ".join(
        f"<a href='#check-{e(cs.check.id, quote=True)}'>{e(cs.check.title)}</a> "
        f"<code class='fid'>{e(cs.check.id)}</code> ({e(STATUS_LABEL[cs.status])})"
        for cs in checks) + "</p>")


def _file_hint(cs: CheckStatus) -> str:
    """For a failed or to-do card: which table of the --attest file does what."""
    e = html.escape
    parts = []
    bad = [f'[findings."{fid}"]' for fid in dict.fromkeys(
        m.finding for m in cs.measured if m.severity is not None and m.severity != Severity.OK)]
    if bad:
        parts.append("To accept as a risk: " + ", ".join(f"<code>{e(t)}</code>" for t in bad))
    if cs.check.manual:
        table = f'[checks."{cs.check.id}"]'
        parts.append(f"To answer it: <code>{e(table)}</code>")
    if not parts:
        return "Measured only: a scan answers it, not the --attest file"
    return " · ".join(parts) + " (in the --attest file)"


def _finding_ref(fid: str, by_id, source: str | None) -> str:
    """A finding id, linked to its card when this scan's report has one."""
    e = html.escape
    ref = (f"<a href='#finding-{e(fid, quote=True)}'><code>{e(fid)}</code></a>"
           if source == THIS_SCAN and fid in by_id else f"<code>{e(fid)}</code>")
    return ref + (f" <small>from {e(source)}</small>" if source and source != THIS_SCAN else "")


def _failed_items_html(cs: CheckStatus, by_id, number: dict, this: str = THIS_SCAN) -> list[str]:
    """One item per red or orange finding behind a failed check: the finding (linked
    to its card when this report's scan measured it), its colour, an acceptance, and
    its fixes (linked)."""
    e = html.escape
    out = []
    for m in cs.measured:
        if m.severity is None or m.severity == Severity.OK:
            continue
        item = (f"{_finding_ref(m.finding, by_id, _source(m, this))} "
                f"{html_tag(m.severity.colour, m.severity.colour)}")
        acc = cs.acceptances.get(m.finding)
        if acc is not None:
            item += f"; {e(acc.describe())}"
        f = by_id.get(m.finding) if _own(m, this) else None
        nums = sorted({number[fx.key()] for fx in f.product_fixes}) if f else []
        if nums:
            item += "; how to fix: " + ", ".join(f"<a href='#fix-{n}'>#{n}</a>" for n in nums)
        out.append(item)
    return out
