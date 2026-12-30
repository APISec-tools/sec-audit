"""prodscan's knowledge base as a readable HTML catalogue (--kb-html): per product,
the production checklist (every check's id, what measures it, what to check by hand
and how), what the probes contact, and every fix a report can show. Built on
tlsscan's catalogue (tlsscan.kbview).

The credentials probe's password is never shown, as everywhere else."""

from __future__ import annotations

import html
from datetime import date

from tlsscan.kbview import (
    Filter,
    accent,
    attrs,
    codes,
    detail,
    findings_index,
    fix_count,
    index_tile,
    links,
    page,
    product_fixes,
    product_header,
)
from tlsscan.report import md

from . import __version__
from .findings import PROD_FINDING_IDS
from .kb import PROD_SECTIONS, ProdCheck, ProdKB

# A check card's accent says what answers it
_MODE_ACCENT = {"measured": "#58a6ff", "manual": "#d29922", "both": "#bc8cff"}
_MODE_LABEL = {"measured": "measured", "manual": "by hand", "both": "measured + by hand"}


def _mode(c: ProdCheck) -> str:
    if c.verified_by and c.manual:
        return "both"
    return "measured" if c.verified_by else "manual"


def _check_card(c: ProdCheck, pid: str, origin: str = "") -> str:
    """One check: its id, title (linked to its guideline), what measures it, the
    table that answers it in the --attest file, and what to check by hand and how."""
    e = html.escape
    mode = _mode(c)
    badges = [f"<span class='badge'>{e(c.section)}</span>",
              f"<span class='badge {mode}'>{_MODE_LABEL[mode]}</span>"]
    if origin:
        badges.insert(0, f"<span class='badge' title='from {e(origin, quote=True)}'>"
                         f"{e(c.product_id)}</span>")
    measured = codes(c.verified_by)
    if c.verified_by and c.component:
        measured += f" <small>with a scan of the {e(c.component)} component</small>"
    table = f'[checks."{c.id}"]'
    out = [f"<div class='card' id='check-{e(pid, quote=True)}-{e(c.id, quote=True)}' "
           f"style='--accent:{_MODE_ACCENT[mode]}'"
           + attrs(product=pid, kind="check", section=c.section, mode=mode,
                   search=" ".join((c.id, c.title, *c.verified_by, c.manual, origin)))
           + ">",
           f"<div class='card-header'><code class='fid'>{e(c.id)}</code>"
           f"<div class='badges'>{''.join(badges)}</div></div>",
           f"<p class='card-desc'>{e(c.title)}</p>",
           detail([("Measured by", measured),
                   ("Answer", f"<code>{e(table)}</code>" if c.manual else
                    f"a scan, or <code>{e(table)}</code> with status = \"not-applicable\""
                    if c.applies_if else "a scan"),
                   ("Applies if", md(c.applies_if) if c.applies_if else "")])]
    if c.manual:
        out.append(f"<p class='text'>{md(c.manual)}</p>")
    commands = [(label, text) for label, text in (("VM", c.vm), ("Kubernetes", c.k8s)) if text]
    if commands:
        out.append("<details><summary>How to check: "
                   + ", ".join(label for label, _ in commands) + "</summary>"
                   + "".join(f"<p class='text'><b>{label}:</b> {md(text)}</p>"
                             for label, text in commands) + "</details>")
    if c.notes:
        out.append(f"<details><summary>Notes</summary><p class='text'>{md(c.notes)}</p>"
                   "</details>")
    out.append(f"<div class='remediation'><span class='fix-icon'>⚑</span>Guideline: "
               f"{links([c.source], short=True)}</div></div>")
    return "".join(out)


def _checklist(kb: ProdKB, pid: str) -> str:
    e = html.escape
    checks = kb.prod_checks(pid)
    names = {p.id: p.name for p in kb.products.values()}
    out = [f"<div class='group' id='checks-{e(pid, quote=True)}'><h3 class='group-title'>"
           f"Production checklist <small>{len(checks)} checks</small></h3>"
           "<p class='group-note'>In the --attest file, <code>[checks.\"id\"]</code> answers a "
           "check with a part to do by hand; a check measured only by findings is answered by "
           "a scan.</p>"]
    for section in PROD_SECTIONS:
        rows = [c for c in checks if c.section == section]
        if not rows:
            continue
        out.append(f"<div class='group' id='checks-{e(pid, quote=True)}-{e(section)}'>"
                   f"<h4 class='sub-title'>{e(section)} <small>{len(rows)}</small></h4>"
                   "<div class='card-grid'>")
        for c in rows:
            origin = names.get(c.product_id, c.product_id) if c.product_id != pid else ""
            out.append(_check_card(c, pid, origin))
        out.append("</div></div>")
    out.append("</div>")
    return "".join(out)


def _profile(kb: ProdKB, pid: str) -> str:
    """What the probes contact, before any port offset."""
    e = html.escape
    prof = kb.prod_profile(pid)
    if prof is None:
        return ""
    out = [f"<div class='group' id='probes-{e(pid, quote=True)}'><h3 class='group-title'>"
           "What the probes contact</h3><div class='block'" + attrs(product=pid, kind="probe")
           + ">"]
    if prof.ports:
        out.append("<table><tr><th>Port</th><th>Serves</th><th>Name</th><th>Source</th></tr>")
        for pp in sorted(prof.ports, key=lambda x: x.port):
            role = pp.role + (" (internal: only with --outside)" if pp.role == "internal" else "")
            out.append(f"<tr><td>{pp.port}</td><td>{e(role)}</td><td>{e(pp.name)}"
                       + (f"<br><small>{e(pp.notes)}</small>" if pp.notes else "")
                       + f"</td><td>{links([pp.source])}</td></tr>")
        out.append("</table>")
    if prof.paths:
        out.append("<table><tr><th>Path</th><th>Checked for</th><th>Name</th><th>Source</th>"
                   "</tr>")
        for pa in prof.paths:
            roles = ", ".join("admin (only with --outside)" if r == "admin" else r
                              for r in pa.roles)
            out.append(f"<tr><td><code>{e(pa.path)}</code></td><td>{e(roles)}</td>"
                       f"<td>{e(pa.name)}</td><td>{links([pa.source])}</td></tr>")
        out.append("</table>")
    rows = []
    if prof.credentials_probe is not None:
        cp = prof.credentials_probe
        rows.append(("Credentials", f"one request to <code>{e(cp.path)}</code> with the "
                     "published default credentials, only with --try-default-credentials "
                     f"({links([cp.source])})"))
    for dc in prof.default_certs:
        subject = ", ".join(f"{k}={v}" for k, v in dc.subject)
        rows.append(("Shipped cert", f"self-signed with {e(subject)}, or {len(dc.sha256)} "
                     f"known fingerprint{'s' if len(dc.sha256) != 1 else ''} "
                     f"({links([dc.source])})"))
    rows.append(("Base port", f"{prof.base_port} (the offset is added to every port)"))
    out.append("<dl class='kv'>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows)
               + "</dl></div></div>")
    return "".join(out)


def render_prod_kb_html(kb: ProdKB, today: date | None = None) -> str:
    """prodscan's catalogue: an index, then per product its checklist, what the
    probes contact and its fixes; the prod-* finding ids."""
    today = today or date.today()
    pids = kb.checklist_products()
    body, index = [], []
    for i, pid in enumerate(pids):
        p = kb.products[pid]
        colour = accent(i)
        n_checks, n_fixes = len(kb.prod_checks(pid)), fix_count(kb.tls, pid)
        count = f"{n_checks} checks · {n_fixes} fixes"
        extra = []
        if p.reviewed:
            extra.append(("Checklist", f"reviewed {html.escape(p.reviewed)}"))
        prof = kb.prod_profile(pid)
        if prof is not None and prof.guidelines:
            extra.append(("Guidelines", links(prof.guidelines)))
        head = product_header(p.tls, colour, count, extra, on_page=pids) if p.tls else ""
        body.append(f"<section class='product'{attrs(product=pid)}>" + head
                    + _checklist(kb, pid) + _profile(kb, pid) + product_fixes(kb.tls, pid)
                    + "</section>")
        jumps = [(f"checks-{pid}", "Checklist")] + (
            [(f"probes-{pid}", "Probes")] if prof is not None else []) + [
            (f"fixes-{pid}", "Fixes")]
        index.append(index_tile(pid, p.name, colour, count, jumps))
    body.append(findings_index(kb.tls, pids, PROD_FINDING_IDS))
    index.append(index_tile("", "Finding ids", "#8b949e",
                            f"{len(PROD_FINDING_IDS)} prod-* ids, with the products that fix "
                            "each", [], anchor="findings"))
    filters = [
        Filter("product", "Product", [("all", "All")] + [(pid, kb.products[pid].name)
                                                         for pid in pids]),
        Filter("kind", "Show", [("all", "All"), ("check", "Checks"), ("fix", "Fixes"),
                                ("probe", "Probes")]),
        Filter("section", "Section", [("all", "All")] + [(s, s) for s in PROD_SECTIONS]),
        Filter("mode", "Answered", [("all", "All"), ("measured", "Measured"),
                                    ("manual", "By hand"), ("both", "Both")]),
    ]
    n_checks = sum(len(kb.prod_checks(pid)) for pid in pids)
    meta = (f"{len(pids)} products · {n_checks} checks · generated {today.isoformat()} · "
            f"prodscan {__version__} · the TLS findings are in tlsscan --kb-html")
    return page("prodscan knowledge base", html.escape(meta), index, body, filters)
