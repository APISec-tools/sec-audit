"""prodscan's sections of tlsscan's reports: the completion report against the
product's production checklist, and what the probes and the configuration review
saw. tlsscan's renderers call these through the extension (extension.py), after
the unknowns and before "How to fix"."""

from __future__ import annotations

import html

from tlsscan.extension import HtmlContext, TextContext
from tlsscan.findings import Finding, Severity
from tlsscan.report import html_tag, md

from .completion import (
    ATTESTED,
    FAILED,
    NOT_APPLICABLE,
    THIS_SCAN,
    TO_DO,
    VERIFIED,
    VERIFIED_ATTESTED,
    CheckStatus,
    Completion,
)
from .kb import PROD_SECTIONS

# Added to the HTML report's style sheet: the progress bars and the commands of the
# to-do cards
CSS = """
.bar{display:flex;height:8px;min-width:120px;border-radius:4px;overflow:hidden;background:#e9e9ee}
.bar i{display:block}.bar i.done{background:var(--green)}.bar i.failed{background:var(--red)}
.card .cmd{font-size:13px;margin-top:6px}.card .cmd b{margin-right:4px}
"""

STATUS_LABEL = {FAILED: "failed", TO_DO: "to do", ATTESTED: "attested",
                VERIFIED_ATTESTED: "verified + attested", VERIFIED: "verified",
                NOT_APPLICABLE: "not applicable"}
_STATUS_COLOUR = {FAILED: "red", TO_DO: "none", ATTESTED: "green", VERIFIED_ATTESTED: "green",
                  VERIFIED: "green", NOT_APPLICABLE: "none"}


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


def _check_json(cs: CheckStatus) -> dict:
    c, a = cs.check, cs.attestation
    return {
        "id": c.id, "section": c.section, "title": c.title, "status": cs.status,
        "reason": cs.reason, "conflict": cs.conflict or None, "component": c.component,
        "verified_by": [{"id": m.finding,
                         "severity": m.severity.colour if m.severity is not None else None,
                         "from": m.source} for m in cs.measured],
        "attestation": {"status": a.status, "by": a.by or None, "date": _iso(a.date),
                        "note": a.note or None} if a is not None else None,
        "manual": c.manual or None, "vm": c.vm or None, "k8s": c.k8s or None,
        "applies_if": c.applies_if or None, "source": c.source,
    }


def prod_json(ext, comp: Completion) -> dict:
    cfg = ext.config
    return {
        "product": comp.product_id, "name": comp.product_name, "reviewed": comp.reviewed,
        "guidelines": comp.guidelines, "deployment": comp.deployment,
        "outside": ext.prod is not None and ext.prod.outside,
        "not_applicable_findings": sorted(cfg.not_applicable)
        if cfg is not None and not cfg.error else [],
        "probes": _probes_json(ext),
        "config": {"path": cfg.path, "rules": cfg.rules, "modified": _iso(cfg.modified),
                   "offset": cfg.offset, "error": cfg.error, "notes": cfg.notes}
        if cfg is not None else None,
        "summary": comp.summary(),
        "checks": [_check_json(cs) for cs in comp.checks],
        "notes": comp.notes,
    }


def _prod_notes(ext, comp: Completion) -> list[str]:
    """What the reader needs to trust the production-setup numbers: where the port
    offset came from, how old the configuration copy is, attestation-file notes."""
    out = []
    if ext.prod is not None:
        out += ext.prod.notes
    if ext.config is not None:
        age = (f", modified {ext.config.modified:%Y-%m-%d}" if ext.config.modified else "")
        out.append(f"configuration reviewed: {ext.config.path}{age}")
        out += ext.config.notes
    return out + comp.notes


def _failed_lines(cs: CheckStatus, by_id: dict[str, Finding], number: dict) -> list[str]:
    """One line per red or orange finding behind a failed check, with its fixes."""
    out = []
    for m in cs.measured:
        if m.severity is None or m.severity == Severity.OK:
            continue
        line = f"{m.finding}: {m.severity.colour}"
        if m.source and m.source != THIS_SCAN:
            line += f" (from {m.source})"
        f = by_id.get(m.finding) if m.source == THIS_SCAN else None
        nums = sorted({number[fx.key()] for fx in f.product_fixes}) if f else []
        if nums:
            line += "; how to fix: " + ", ".join(f"#{n}" for n in nums)
        out.append(line)
    return out



def prod_text(ext, comp: Completion, ctx: TextContext) -> None:
    w, wrap, st, by_id, number, brief = (ctx.write, ctx.wrap, ctx.style, ctx.findings,
                                         ctx.fix_numbers, ctx.brief)
    w("")
    reviewed = f"  (guidelines reviewed {comp.reviewed})" if comp.reviewed else ""
    w(st.bold(f"PRODUCTION SETUP: {comp.product_name.upper()}") + st.dim(reviewed))
    for url in comp.guidelines:
        w(st.dim("  Guidelines: " + url))
    summary = comp.summary()
    w("")
    w(st.dim(f"  {'section':<10}{'done':>6}{'failed':>8}{'to do':>7}{'n/a':>5}{'total':>7}"))
    for section in (*PROD_SECTIONS, "total"):
        c = summary[section]
        if not c["total"] and not c[NOT_APPLICABLE]:
            continue
        pct = f"  {round(100 * c['done'] / c['total'])}%" if c["total"] else ""
        row = (f"  {section:<10}{c['done']:>6}{c[FAILED]:>8}{c[TO_DO]:>7}"
               f"{c[NOT_APPLICABLE]:>5}{c['total']:>7}")
        w((st.bold(row) if section == "total" else row) + st.dim(pct))

    failed = comp.with_status(FAILED)
    if failed:
        w("")
        w("  " + st.red(st.bold(f"Failed ({len(failed)})")))
        for cs in failed:
            w(f"    {st.red('✗') if st.on else '[x]'} {st.bold(cs.check.title)}"
              + st.dim(f"  ({cs.check.id})"))
            for line in _failed_lines(cs, by_id, number):
                w(st.dim("        - ") + line)
            if cs.conflict:
                wrap("Conflict: " + cs.conflict, "        ")

    todo = comp.with_status(TO_DO)
    if todo:
        w("")
        w("  " + st.bold(f"To do ({len(todo)})"))
        for section in PROD_SECTIONS:
            rows = [cs for cs in todo if cs.check.section == section]
            if not rows:
                continue
            w("    " + st.dim(section))
            for cs in rows:
                w(f"    {'○' if st.on else '[ ]'} {cs.check.title}" + st.dim(f"  ({cs.check.id})"))
                if cs.reason:
                    wrap(cs.reason, "        ")
                if brief:
                    continue
                if cs.check.manual:
                    wrap("Check: " + cs.check.manual, "        ")
                if cs.check.vm and comp.deployment != "k8s":
                    wrap("VM: " + cs.check.vm, "        ")
                if cs.check.k8s and comp.deployment != "vm":
                    wrap("Kubernetes: " + cs.check.k8s, "        ")

    attested = comp.with_status(ATTESTED, VERIFIED_ATTESTED, NOT_APPLICABLE)
    attested = [cs for cs in attested if cs.attestation is not None]
    if attested:
        w("")
        w("  " + st.bold(f"Attested ({len(attested)})"))
        for cs in attested:
            a = cs.attestation
            who = ", ".join(x for x in (a.by, _iso(a.date)) if x)
            w(f"    {st.green('✓') if st.on else '[a]'} {cs.check.title}"
              + st.dim(f"  ({cs.check.id}: {STATUS_LABEL[cs.status]}"
                       + (f", by {who}" if who else "") + ")"))
            if a.note and not brief:
                wrap(a.note, "        ")

    verified = comp.with_status(VERIFIED)
    if verified and not brief:
        w("")
        wrap(f"Verified ({len(verified)}): " + ", ".join(cs.check.id for cs in verified), "  ")

    notes = _prod_notes(ext, comp)
    if notes and not brief:
        w("")
        for note in notes:
            wrap(note, "  ")



def prod_html(ext, comp: Completion, ctx: HtmlContext) -> None:
    p, by_id, number = ctx.write, ctx.findings, ctx.fix_numbers
    e = html.escape
    reviewed = f" <small>guidelines reviewed {e(comp.reviewed)}</small>" if comp.reviewed else ""
    p(f"<h2 id='prod-setup'>Production setup: {e(comp.product_name)}{reviewed}</h2>")
    for url in comp.guidelines:
        p(f"<p class='src'>Guidelines: <a href='{e(url, quote=True)}' "
          f"rel='noopener noreferrer'>{e(url)}</a></p>")
    summary = comp.summary()
    p("<table><tr><th>Section</th><th>Progress</th><th>Done</th><th>Failed</th>"
      "<th>To do</th><th>N/A</th><th>Total</th></tr>")
    for section in (*PROD_SECTIONS, "total"):
        c = summary[section]
        if not c["total"] and not c[NOT_APPLICABLE]:
            continue
        done = 100 * c["done"] / c["total"] if c["total"] else 0
        bad = 100 * c[FAILED] / c["total"] if c["total"] else 0
        bar = (f"<div class='bar' title='{round(done)}% done'><i class='done' "
               f"style='width:{done:.1f}%'></i><i class='failed' style='width:{bad:.1f}%'>"
               "</i></div>")
        name = f"<b>{e(section)}</b>" if section == "total" else e(section)
        p(f"<tr><td>{name}</td><td>{bar}</td><td>{c['done']}</td><td>{c[FAILED]}</td>"
          f"<td>{c[TO_DO]}</td><td>{c[NOT_APPLICABLE]}</td><td>{c['total']}</td></tr>")
    p("</table>")

    def source(cs: CheckStatus) -> str:
        return (f"<p class='src'>Guideline: <a href='{e(cs.check.source, quote=True)}' "
                f"rel='noopener noreferrer'>{e(cs.check.source)}</a></p>")

    failed = comp.with_status(FAILED)
    if failed:
        p(f"<h4>Failed <small>{len(failed)}</small></h4>")
        for cs in failed:
            p(f"<div class='card red'><h3>{e(cs.check.title)} <small>{e(cs.check.id)}</small></h3>")
            lines = _failed_lines(cs, by_id, number)
            if lines:
                p("<ul>" + "".join(f"<li>{e(x)}</li>" for x in lines) + "</ul>")
            if cs.conflict:
                p(f"<p>{html_tag('orange', 'conflict')} {e(cs.conflict)}</p>")
            p(source(cs) + "</div>")

    todo = comp.with_status(TO_DO)
    if todo:
        p(f"<h4>To do <small>{len(todo)}</small></h4>")
        for section in PROD_SECTIONS:
            for cs in (x for x in todo if x.check.section == section):
                c = cs.check
                p(f"<div class='card grey'><h3>{e(c.title)} <small>{e(section)} · "
                  f"{e(c.id)}</small></h3>")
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
                p(source(cs) + "</div>")

    attested = [cs for cs in comp.with_status(ATTESTED, VERIFIED_ATTESTED, NOT_APPLICABLE)
                if cs.attestation is not None]
    if attested:
        p(f"<h4>Attested <small>{len(attested)}</small></h4><table><tr><th>Check</th>"
          "<th>Status</th><th>By</th><th>Date</th><th>Note</th></tr>")
        for cs in attested:
            a = cs.attestation
            p(f"<tr><td>{e(cs.check.title)}</td><td>"
              f"{html_tag(_STATUS_COLOUR[cs.status], STATUS_LABEL[cs.status])}</td>"
              f"<td>{e(a.by)}</td><td>{e(_iso(a.date) or '')}</td><td>{e(a.note)}</td></tr>")
        p("</table>")

    verified = comp.with_status(VERIFIED)
    if verified:
        p(f"<h4>Verified <small>{len(verified)}</small></h4><p>"
          + " ".join(html_tag("green", cs.check.title) for cs in verified) + "</p>")

    for note in _prod_notes(ext, comp):
        p(f"<p class='note'>{e(note)}</p>")
