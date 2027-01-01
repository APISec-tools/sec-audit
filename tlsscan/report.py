"""Render a scan and its findings: the JSON and standalone HTML reports, and the
summary a terminal shows at the end of a run."""

from __future__ import annotations

import html
import re
import shutil
import textwrap
from pathlib import Path

from . import __version__
from .compare import Change, Comparison
from .constants import GROUPS_BY_CODE, Strength, version_name
from .extension import HtmlContext, SummaryContext
from .findings import Finding, Severity, finding_ids, not_applicable, unknowns, verdict
from .kb import Selection, unique_fixes
from .scanner import FROM_DEFAULT, ScanResult
from .x509 import CertInfo, matches_hostname

# --- shared helpers ------------------------------------------------------------


def _where(r: ScanResult) -> str:
    if not r.scheme:  # no scan: an extension's offline review (see extension.py)
        return f"{r.host} (offline review)" if r.host else "offline review"
    host = f"[{r.host}]" if ":" in r.host else r.host
    return f"{r.scheme}://{host}:{r.port}"


def _tool(r: ScanResult) -> tuple[str, str, str]:
    """The tool name and version, and the HTML title, for the reports' headers: those of
    the tool built on tlsscan that attached an extension, if any (see extension.py)."""
    for ext in r.extensions.values():
        return ext.tool[0], ext.tool[1], ext.title
    return "tlsscan", __version__, "TLS report"


def _tool_line(r: ScanResult) -> str:
    name, version, _ = _tool(r)
    return f"{name} {version}" + (f" (tlsscan {__version__})" if name != "tlsscan" else "")


def recompute_line(r: ScanResult) -> str | None:
    """What a recomputed report (--from) says first: that no test ran, and how old the
    measurements are. None for a report of a run that tested."""
    rc = r.recomputed
    if rc is None:
        return None
    days = rc.age_days(r.started)
    age = "today" if days < 1 else "1 day ago" if days == 1 else f"{days} days ago"
    return (f"Recomputed {rc.at:%Y-%m-%d %H:%M} UTC from {rc.path}: no test was run and "
            f"nothing was sent. The measurements are those of the scan of "
            f"{r.started:%Y-%m-%d %H:%M} UTC ({age}, by {rc.tool or 'an unknown version'}); "
            f"only the attest file given now, if any, and the knowledge base were applied.")


def file_link(path: Path, text: str) -> str:
    """A link to a local file the run itself found (the earlier report beside --from):
    a file: URI built from the resolved path, never from a value in a report."""
    e = html.escape
    return f"<a href='{e(path.resolve().as_uri(), quote=True)}'>{e(text)}</a>"


def _has_verdict(r: ScanResult, findings: list[Finding]) -> bool:
    """Whether the findings make a verdict: some were found, or there was a scan and
    nothing was left unknown."""
    return bool(findings) or (bool(r.sections) and not unknowns(r))


def _duration(r: ScanResult) -> str:
    if not r.finished:
        return ""
    return f"{(r.finished - r.started).total_seconds():.1f} s"


def _counts(findings: list[Finding]) -> dict[Severity, int]:
    """Per severity, the findings that count: an accepted risk is counted apart."""
    return {s: sum(f.severity == s and f.accepted is None for f in findings) for s in Severity}


def _accepted(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.accepted is not None]


# The groups the findings are shown in: red, orange, the accepted risks, green
_GROUPS = ("red", "orange", "accepted", "green")
_GROUP_LABEL = {"red": Severity.MUST.label, "orange": Severity.COULD.label,
                "accepted": "Accepted risk", "green": Severity.OK.label}


def _group(findings: list[Finding], name: str) -> list[Finding]:
    if name == "accepted":
        return _accepted(findings)
    return [f for f in findings if f.severity.colour == name and f.accepted is None]


def options_line(r: ScanResult) -> str:
    """The settings worth a glance, on one line: the tests that ran, and every setting
    not left at its default, each with where it came from."""
    return " · ".join(f"{o.name} {o.value} ({o.source})" for o in r.options
                      if o.name == "tests" or o.source != FROM_DEFAULT)


def _order_note(r: ScanResult, v: int) -> str:
    enforced = r.server_order.get(v)
    if enforced is None:
        return ""
    if enforced:
        return "server preference order"
    if all(c.strength == Strength.STRONG for c in r.ciphers.get(v, [])):
        return "client order (all suites strong)"
    pick = r.weak_first_pick.get(v)
    if pick is not None and pick.strength == Strength.STRONG:
        return "server prefers strong suites, client order among them"
    return "client chooses"


_RANK = {Strength.STRONG: 0, Strength.WEAK: 1, Strength.INSECURE: 2}


def _display_order(r: ScanResult, v: int) -> list:
    """Server preference order when it has one, otherwise strongest first."""
    cs = r.ciphers[v]
    if r.server_order.get(v):
        return cs
    return sorted(cs, key=lambda c: _RANK[c.strength])


def _cert_rows(r: ScanResult, max_names: int = 10) -> list[tuple[str, str]] | None:
    """(label, value) rows describing the certificate, or None if it was not checked."""
    c = r.cert if "certs" in r.sections else None
    if c is None:
        return None
    i = c.info
    if i is None:
        return [("Status", f"not checked: {c.error}")]
    names = i.san_dns + i.san_ip
    shown = ", ".join(names[:max_names]) or "none"
    if len(names) > max_names:
        shown += f" … and {len(names) - max_names} more"
    left = i.days_left(r.started)
    validity = (f"{i.not_before:%Y-%m-%d %H:%M} to {i.not_after:%Y-%m-%d %H:%M} UTC  "
                + (f"({left} days left)" if left > 0 else "(expired)"))
    if c.trusted:
        trust = f"trusted ({c.trust_store})"
    elif c.trusted is False:
        trust = f"not trusted: {c.verify_message} ({c.trust_store})"
    else:
        trust = f"not determined: {c.trust_error}"
    return [
        ("Subject", i.subject or "(empty)"),
        ("Alt names", shown),
        ("Issuer", i.issuer + ("  (self-issued)" if i.self_issued else "")),
        ("Valid", validity),
        ("Lifespan", f"{round(i.lifespan_days)} days"),
        ("Key", i.key_label() + (f", exponent {i.key_exponent}"
                                 if i.key_exponent is not None else "")),
        ("Signature", i.sig_alg),
        ("Serial", i.serial),
        ("SHA-256", i.sha256),
        ("Trust", trust),
    ] + [("Intermediate", f"{ca.subject}  ({ca.key_label()}, {ca.sig_alg})")
         for ca in c.intermediates] + (
        [("Trust anchor", f"{c.trust_anchor.subject}  ({c.trust_anchor.key_label()})")]
        if c.trust_anchor else []) + [("Chain", note) for note in c.chain_notes] + (
        [("Client cert", ("required by the server: certificate read from the unencrypted "
                          "TLS 1.2 (or older) handshake messages"))]
        if c.client_cert_required else [])


def _ca_json(ca: CertInfo) -> dict:
    return {"subject": ca.subject, "issuer": ca.issuer, "key_type": ca.key_type,
            "key_bits": ca.key_bits, "curve": ca.curve, "key_exponent": ca.key_exponent,
            "signature_algorithm": ca.sig_alg, "sha256": ca.sha256}


def _cert_json(r: ScanResult) -> dict | None:
    c = r.cert if "certs" in r.sections else None
    if c is None:
        return None
    out = {"error": c.error, "trust": {
        "trusted": c.trusted, "store": c.trust_store, "code": c.verify_code,
        "message": c.verify_message or None, "error": c.trust_error},
        "client_cert_required": c.client_cert_required,
        "intermediates": [_ca_json(ca) for ca in c.intermediates],
        "trust_anchor": _ca_json(c.trust_anchor) if c.trust_anchor else None,
        "chain_notes": c.chain_notes, "intermediates_checked": c.intermediates_checked}
    i = c.info
    if i is not None:
        name = r.sni or r.host
        out.update({
            "subject": i.subject, "subject_cn": i.subject_cn, "issuer": i.issuer,
            "self_issued": i.self_issued, "san_dns": i.san_dns, "san_ip": i.san_ip,
            "not_before": i.not_before.isoformat(), "not_after": i.not_after.isoformat(),
            "days_left": i.days_left(r.started), "lifespan_days": round(i.lifespan_days),
            "key_type": i.key_type, "key_bits": i.key_bits, "curve": i.curve,
            "key_exponent": i.key_exponent,
            "signature_algorithm": i.sig_alg, "serial": i.serial, "sha256": i.sha256,
            "hostname_checked": name, "hostname_match": matches_hostname(name, i),
        })
    return out


def _hsts_json(h) -> dict | None:
    p = h.hsts_policy
    if h.hsts is None or p is None:
        return None
    return {"value": h.hsts, "valid": p.valid, "problem": p.problem or None,
            "max_age": p.max_age, "include_subdomains": p.include_subdomains,
            "preload": p.preload}


def _hsts_line(h) -> str:
    """The HSTS header as shown in the HTTP details: cleaned value, or none."""
    if h.hsts is None:
        return "none"
    return h.hsts + ("" if h.hsts_policy is None or h.hsts_policy.valid
                     else f"  (invalid: {h.hsts_policy.problem})")


def _numbered_fixes(findings: list[Finding]) -> tuple[list, dict]:
    """[(n, fix, findings_it_resolves)], and a lookup fix.key() -> n."""
    entries = [(i + 1, fx, fs) for i, (fx, fs) in enumerate(unique_fixes(findings))]
    return entries, {fx.key(): n for n, fx, _ in entries}


# --- JSON ----------------------------------------------------------------------


def to_json(r: ScanResult, findings: list[Finding], sel: Selection | None = None,
            cmp: Comparison | None = None) -> dict:
    counts = _counts(findings)
    entries, _ = _numbered_fixes(findings)
    product = None
    if sel is not None:
        product = {
            "id": sel.product.id, "name": sel.product.name, "versions": sel.product.versions,
            "components": [c.id for c in sel.components], "reviewed": sel.product.reviewed,
            "note": sel.note or None,
        }
    findings_json = []
    for f in findings:
        d = f.to_dict()
        d["product_fixes"] = [f"{fx.product_id}:{fx.id}" for fx in f.product_fixes]
        findings_json.append(d)
    return {
        "tool": {"name": _tool(r)[0], "version": _tool(r)[1]}
        | ({"tlsscan": __version__} if _tool(r)[0] != "tlsscan" else {}),
        "target": {"scheme": r.scheme, "host": r.host, "port": r.port, "ip": r.ip, "sni": r.sni,
                   "product": product},
        "started": r.started.isoformat(),
        "finished": r.finished.isoformat() if r.finished else None,
        "sections": sorted(r.sections),
        # The settings of the run and where each came from (a recompute keeps the
        # earlier scan's, and says which it set itself)
        "options": [o.to_dict() for o in r.options],
        # Finding ids this tlsscan can evaluate, so that a later --compare tells a
        # check this version did not have from a new problem.
        "checks": sorted(finding_ids(r)),
        "verdict": verdict(findings).colour if _has_verdict(r, findings) else "unknown",
        "counts": {**{s.colour: counts[s] for s in Severity}, "accepted": len(_accepted(findings)),
                   "unknown": len(unknowns(r)), "not_applicable": len(not_applicable(r))},
        "findings": findings_json,
        "unknown": [u.to_dict() for u in unknowns(r)],
        # Checks with nothing to judge on this server (TLS 1.2 off: no CBC suite in it):
        # measured, not counted in the verdict
        "not_applicable": [n.to_dict() for n in not_applicable(r)],
        "product_fixes": [fx.to_dict() for _, fx, _ in entries],
        "comparison": cmp.to_dict() if cmp is not None else None,
        # Set when this report was recomputed from an earlier one (--from): no test
        # ran; started and finished are that scan's
        "recomputed": r.recomputed.to_dict() if r.recomputed is not None else None,
        "protocols": {version_name(v): ok for v, ok in sorted(r.protocols.items(), reverse=True)},
        "ciphers": {
            version_name(v): {
                "server_order": r.server_order.get(v),
                "weak_first_pick": (r.weak_first_pick[v].name if v in r.weak_first_pick else None),
                "suites": [
                    {"code": f"0x{c.code:04X}", "name": c.name, "strength": str(c.strength),
                     "forward_secret": c.forward_secret, "aead": c.aead}
                    for c in cs
                ],
            }
            for v, cs in sorted(r.ciphers.items(), reverse=True)
        },
        "groups": [
            {"code": f"0x{g:04X}", "name": GROUPS_BY_CODE[g].name,
             "pqc": GROUPS_BY_CODE[g].pqc, "supported": ok}
            for g, ok in r.groups.items()
        ],
        "pqc": {
            "supported": any(ok and GROUPS_BY_CODE[g].pqc and not GROUPS_BY_CODE[g].obsolete
                             for g, ok in r.groups.items()),
            "groups": [GROUPS_BY_CODE[g].name for g, ok in r.groups.items()
                       if ok and GROUPS_BY_CODE[g].pqc],
        } if "groups" in r.sections else None,
        "dh_bits": r.dh_bits,
        "secure_renegotiation": r.secure_renegotiation,
        "compression": r.compression,
        "certificate": _cert_json(r),
        "http": {
            "status": r.http.status,
            "headers": [{"name": k, "value": v} for k, v in r.http.headers],
            "hsts": _hsts_json(r.http),
            "error": r.http.error,
        } if r.http is not None else None,
        "notes": r.notes,
    } | {name: ext.to_json(r, findings) for name, ext in r.extensions.items()}


# --- Terminal summary ------------------------------------------------------------------


class Style:
    def __init__(self, colour: bool):
        self.on = colour

    def _w(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def bold(self, s): return self._w("1", s)
    def dim(self, s): return self._w("2", s)
    def red(self, s): return self._w("31", s)
    def orange(self, s): return self._w("38;5;208", s)
    def green(self, s): return self._w("32", s)

    def sev(self, sev: Severity, s: str) -> str:
        return {Severity.MUST: self.red, Severity.COULD: self.orange, Severity.OK: self.green}[sev](s)

    def strength(self, st: Strength, s: str) -> str:
        return {Strength.INSECURE: self.red, Strength.WEAK: self.orange,
                Strength.STRONG: self.green}[st](s)

    def badge(self, sev: Severity) -> str:
        if self.on:
            # A shape per level, not only a colour: red and green look alike to many
            return self.sev(sev, {Severity.MUST: "✗", Severity.COULD: "!", Severity.OK: "✓"}[sev])
        return {Severity.MUST: "[MUST]", Severity.COULD: "[COULD]", Severity.OK: "[OK]"}[sev]


def _cmp_groups(st, cmp: Comparison):
    return [("fixed", cmp.fixed, st.green), ("improved", cmp.improved, st.green),
            ("worse", cmp.worse, st.red), ("unchanged", cmp.unchanged, st.orange),
            ("new check", cmp.new_checks, st.orange),
            ("not re-checked", cmp.not_rechecked, st.dim),
            ("acceptance ended", cmp.no_longer_accepted, st.red),
            ("accepted", cmp.accepted, st.dim)]


def _before(ch: Change, label: str) -> str:
    """The baseline's side of a change: a new check was not run in the baseline."""
    return ch.before or ("not checked" if label == "new check" else "new")


def _comparison_summary(cmp: Comparison, ctx: SummaryContext) -> None:
    st, w, wrap = ctx.style, ctx.write, ctx.wrap
    w("")
    w(st.bold("CHANGES SINCE BASELINE") + st.dim(f"  {cmp.baseline}"
                                                 + (f", scanned {cmp.baseline_scanned}"
                                                    if cmp.baseline_scanned else "")))
    for warning in cmp.warnings:
        w("  " + st.orange("warning: " + warning))
    for label, items, paint in _cmp_groups(st, cmp):
        for ch in items:
            arrow = f"{_before(ch, label)} → {ch.after or 'not re-checked'}"
            w(f"  {paint(f'{label:<16}')}{ch.title}  " + st.dim(f"({ch.id}: {arrow})"))
            if ch.note:
                wrap(ch.note, " " * 18)
    if not any(items for _, items, _ in _cmp_groups(st, cmp)):
        w(st.dim("  no red or orange findings, before or now"))
    for changes in cmp.extensions.values():
        changes.render_summary(ctx)


def _overall(r: ScanResult, findings: list[Finding], st: Style) -> str:
    """"Overall: MUST CHANGE   2 must change · 1 could change · 1 accepted · 9 OK"."""
    v, c, unk = verdict(findings), _counts(findings), unknowns(r)
    n_accepted = len(_accepted(findings))
    summary = (f"{c[Severity.MUST]} must change · {c[Severity.COULD]} could change · "
               + (f"{n_accepted} accepted · " if n_accepted else "")
               + f"{c[Severity.OK]} OK" + (f" · {len(unk)} unknown" if unk else "")
               + (f" · {len(na)} not applicable" if (na := not_applicable(r)) else ""))
    headline = (st.sev(v, st.bold(v.label.upper())) if _has_verdict(r, findings)
                else st.bold("UNKNOWN"))
    return st.bold("Overall: ") + headline + "   " + summary


def render_summary(r: ScanResult, findings: list[Finding], colour: bool,
                   sel: Selection | None = None, cmp: Comparison | None = None) -> str:
    """What a terminal shows at the end of a run whose reports went to files: the
    verdict, one line per red, orange and accepted finding and per unknown, the
    changes since the baseline, and each extension's summary (render_summary)."""
    st = Style(colour)
    width = min(shutil.get_terminal_size((100, 20)).columns, 110)
    out: list[str] = []
    w = out.append

    # Ids, paths and URLs are never cut (at a hyphen, or when longer than a line), so
    # that they can be copied from the terminal
    keep = {"break_on_hyphens": False, "break_long_words": False}

    def wrap(text: str, indent: str) -> None:
        for line in textwrap.wrap(text, width=width - len(indent), **keep):
            w(indent + line)

    w(st.bold(f"{_tool_line(r)}  {_where(r)}") + (st.dim(f"  ({r.ip})") if r.ip else ""))
    if r.recomputed is not None:
        wrap(recompute_line(r), "")
    if sel is not None:
        w(st.dim("Product: ") + sel.label)
    if r.options:
        out.extend(textwrap.wrap("Options: " + options_line(r), width=width,
                                 subsequent_indent="  ", **keep))
    w(_overall(r, findings, st))
    for name in ("red", "orange"):
        for f in _group(findings, name):
            note = st.dim(f"  {f.acceptance_note}") if f.acceptance_note else ""
            w(f"  {st.badge(f.severity)} {f.title}  " + st.dim(f"({f.id})") + note)
    for f in _accepted(findings):
        w(f"  {'–' if st.on else '[accepted]'} {f.title}  "
          + st.dim(f"({f.id}: {f.severity.colour}, accepted until "
                   f"{f.accepted.expires.isoformat()})"))
    for u in unknowns(r):
        w(f"  {'?' if st.on else '[?]'} {u.title}")
    by_id = {f.id: f for f in findings}
    ctx = SummaryContext(st, w, wrap, by_id)
    if cmp is not None:
        _comparison_summary(cmp, ctx)
    for ext in r.extensions.values():
        ext.render_summary(r, ctx)
    return "\n".join(out)


# --- HTML ----------------------------------------------------------------------

CSS = """
:root{--red:#9b1c1c;--red-bg:#fbeaea;--orange:#a15c07;--orange-bg:#fdf2e4;
--green:#0f766e;--green-bg:#e7f5f3;--grey:#6e6e73;--ink:#1d1d1f;--muted:#6e6e73;--line:#e3e3e8;--bg:#f6f6f8}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
color:var(--ink);background:var(--bg)}
main{max-width:960px;margin:0 auto;padding:32px 24px 64px}
header h1{font-size:26px;margin:0 0 4px}
header .meta{color:var(--muted);font-size:13px}
.recomputed{margin:12px 0;padding:12px 16px;border-radius:10px;background:#eef2fb;
border:1px solid #b9c6e6;color:#24325a;font-size:14px}
h1 small.tag{font-size:13px;font-weight:600;vertical-align:middle;padding:2px 10px;
border-radius:999px;background:#24325a;color:#fff}
.verdict{display:flex;align-items:center;gap:20px;flex-wrap:wrap;margin:24px 0 8px;padding:20px 24px;
border-radius:12px;background:#fff;border:1px solid var(--line)}
.pill{font-weight:700;font-size:18px;padding:6px 16px;border-radius:999px;color:#fff}
.pill.red{background:var(--red)}.pill.orange{background:var(--orange)}.pill.green{background:var(--green)}
.counts{display:flex;gap:18px;font-size:14px}
.counts .count{display:inline-flex;align-items:center;gap:6px}
.mark{display:inline-flex;align-items:center;justify-content:center;width:1.15em;height:1.15em;
border-radius:50%;font:normal 700 .75em/1 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
color:#fff;vertical-align:.1em;margin-right:.35em;flex:none}
.mark.red{background:var(--red)}.mark.orange{background:var(--orange)}.mark.green{background:var(--green)}
.mark.grey{background:var(--grey)}.mark.none{background:#fff;color:var(--muted);box-shadow:inset 0 0 0 1.5px var(--muted)}
.tag .mark{width:auto;height:auto;background:none;color:inherit;margin-right:.3em;font-size:1em}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
h2{font-size:18px;margin:36px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h2.red{color:var(--red)}h2.orange{color:var(--orange)}h2.green{color:var(--green)}
.card{background:#fff;border:1px solid var(--line);border-left:5px solid;border-radius:8px;
padding:14px 18px;margin:10px 0;break-inside:avoid}
.card.red{border-left-color:var(--red)}.card.orange{border-left-color:var(--orange)}
.card.green{border-left-color:var(--green);padding:10px 18px}
.card.grey{border-left-color:#8e8e93}.card.none{border-left-color:#c7c7cc}.pill.grey{background:var(--grey)}h2.grey{color:#636366}
.pill .mark{background:#fff;font-size:.7em}.pill.red .mark{color:var(--red)}.pill.orange .mark{color:var(--orange)}
.pill.green .mark{color:var(--green)}.pill.grey .mark{color:var(--grey)}
nav.jump{position:sticky;top:0;z-index:10;display:flex;flex-wrap:wrap;gap:4px 6px;margin:16px -8px 0;
padding:8px;background:rgba(246,246,248,.94);backdrop-filter:blur(6px);border-bottom:1px solid var(--line)}
nav.jump a{font-size:13px;color:var(--ink);text-decoration:none;padding:3px 10px;border-radius:999px;
background:#fff;border:1px solid var(--line);white-space:nowrap}
nav.jump a:hover{border-color:#0b57d0;color:#0b57d0}nav.jump a.top{color:var(--muted)}
nav.jump .sep{width:1px;align-self:stretch;margin:2px 6px;background:#c7c7cc}
[id]{scroll-margin-top:64px}
a.count{color:inherit;text-decoration:none;border-bottom:1px dotted var(--muted)}a.count:hover{color:#0b57d0}
h2 small{color:var(--muted);font-weight:400;font-size:14px}
.card h3{margin:0;font-size:15px}
code.fid{font-weight:400;color:var(--muted);margin-left:6px;user-select:all}
.card .hint{font-size:12.5px;color:var(--muted);margin-top:8px}.card .hint code{user-select:all}
.card p{margin:6px 0 0}
.card .fix{margin-top:10px;padding:8px 12px;border-radius:6px;background:var(--bg)}
.card .fix b{margin-right:4px}
.card ul{margin:8px 0 0;padding-left:20px;font-size:13px;color:#3a3a3c}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:#eef0f3;padding:1px 5px;border-radius:4px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:8px;
overflow:hidden;font-size:13.5px;margin-bottom:16px}
th,td{text-align:left;padding:7px 12px;border-bottom:1px solid var(--line)}
th{background:#fafafc;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:var(--muted)}
td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.tag{display:inline-block;font-size:12px;font-weight:600;padding:1px 8px;border-radius:999px}
.tag.red{background:var(--red-bg);color:var(--red)}.tag.orange{background:var(--orange-bg);color:var(--orange)}
.tag.green{background:var(--green-bg);color:var(--green)}.tag.none{background:#f0f0f3;color:var(--muted)}
.pref{margin-top:8px;font-size:13.5px}.pref a{color:#0b57d0;text-decoration:none}
.pref a:hover{text-decoration:underline}
h2.howto{color:var(--ink)}
.card.howto h3 small{font-weight:400;color:var(--muted);margin-left:6px}
.card.howto .resolves .tag{margin:2px 4px 2px 0}
.card pre{background:#1d1f23;color:#e8eaed;padding:12px 14px;border-radius:6px;overflow-x:auto;
font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre}
.card pre code{background:none;padding:0;color:inherit;font:inherit}
.card .note{color:#3a3a3c;font-size:13.5px}.card .accepted{font-size:13.5px;color:#3a3a3c}.card .src{font-size:12.5px;color:var(--muted);word-break:break-all}
.card .src a{color:var(--muted)}
h4{margin:18px 0 6px;font-size:14px}h4 small{color:var(--muted);font-weight:400}
footer{margin-top:40px;color:var(--muted);font-size:12px}
@media print{body{background:#fff}main{padding:0}nav.jump{display:none}.verdict,.card,table{border-color:#ccc}
h2{break-after:avoid}.card pre{white-space:pre-wrap;word-break:break-all}}
"""

_STRENGTH_COLOUR = {Strength.INSECURE: "red", Strength.WEAK: "orange", Strength.STRONG: "green"}


def md(text: str) -> str:
    """Escape, then turn `code` spans into <code>."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(text))


def web_link(url: str, text: str | None = None, *, cls: str = "", tooltip: bool = False) -> str:
    """A link to `url`, shown as `text` (by default the URL itself), all escaped.
    Anything but an http(s) URL is shown as text, never as a link: a javascript: URL
    in a shared knowledge-base file would run on a click. Every link a report or page
    takes from a knowledge base goes through here, whatever the loader checked."""
    e = html.escape
    shown = e(url if text is None else text)
    if not url.startswith(("https://", "http://")):
        return shown
    attrs = (f" class='{e(cls, quote=True)}'" if cls else "") + (
        f" title='{e(url, quote=True)}'" if tooltip else "")
    return f"<a href='{e(url, quote=True)}'{attrs} rel='noopener noreferrer'>{shown}</a>"


def html_tag(colour: str, text: str) -> str:
    return f'<span class="tag {colour}">{html.escape(text)}</span>'


# A shape per level, so that colour is never the only cue: red and green look alike to
# most colour-blind readers. "grey" is set aside (an accepted risk), "none" still open.
MARKS = {"red": "✗", "orange": "!", "green": "✓", "grey": "–", "none": "○"}
MARK_WORDS = {"red": "must change", "orange": "could change", "green": "OK",
              "grey": "accepted risk", "none": "to do"}


def mark(colour: str, shape: str | None = None) -> str:
    """The level's shape (or `shape`: "?" for an unknown) in a coloured circle; hidden
    from screen readers, so the text beside it must say the level (`sev_tag` adds a
    hidden word)."""
    return f"<i class='mark {colour}' aria-hidden='true'>{shape or MARKS[colour]}</i>"


def sev_tag(colour: str, text: str) -> str:
    """A tag for something whose level only its colour would show otherwise: the
    level's shape, a word for screen readers, and the text."""
    return (f'<span class="tag {colour}">{mark(colour)}<span class="sr">'
            f'{MARK_WORDS[colour]}: </span>{html.escape(text)}</span>')


def render_html(r: ScanResult, findings: list[Finding], sel: Selection | None = None,
                cmp: Comparison | None = None) -> str:
    e = html.escape
    entries, number = _numbered_fixes(findings)
    by_id = {f.id: f for f in findings}
    v = verdict(findings)
    c = _counts(findings)
    parts: list[str] = []
    p = parts.append

    p("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    p("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    css = CSS + "".join(ext.css for ext in r.extensions.values())
    p(f"<title>{e(_tool(r)[2])}: {e(_where(r))}</title><style>{css}</style></head><body><main id='top'>")

    sni = f" · SNI {e(r.sni)}" if r.sni and r.sni != r.host else ""
    if r.recomputed is not None:
        p(f"<header><h1>{e(_tool(r)[2])}: {e(_where(r))} <small class='tag'>recomputed"
          f"</small></h1><div class='meta'>"
          + (f"IP {e(r.ip)}{sni} · scanned" if r.scheme else "reviewed")
          + f" {r.started:%Y-%m-%d %H:%M} UTC · recomputed {r.recomputed.at:%Y-%m-%d %H:%M}"
          f" UTC · {e(_tool_line(r))}</div>"
          f"<div class='recomputed'><b>Not a live test.</b> {e(recompute_line(r))}</div>")
    elif r.scheme:
        p(f"<header><h1>{e(_tool(r)[2])}: {e(_where(r))}</h1>"
          f"<div class='meta'>IP {e(r.ip)}{sni} · scanned {r.started:%Y-%m-%d %H:%M} UTC "
          f"({_duration(r)}) · {e(_tool_line(r))}</div>")
    else:
        p(f"<header><h1>{e(_tool(r)[2])}: {e(_where(r))}</h1>"
          f"<div class='meta'>reviewed {r.started:%Y-%m-%d %H:%M} UTC · "
          f"{e(_tool_line(r))}</div>")
    if sel is not None:
        reviewed = f" · knowledge base reviewed {e(sel.product.reviewed)}" if sel.product.reviewed else ""
        p(f"<div class='meta'>Product: <b>{e(sel.label)}</b>{reviewed}</div>")
        if sel.note:
            p(f"<div class='meta'>{e(sel.note)}</div>")
    if r.options:
        p(f"<div class='meta'>Options: {e(options_line(r))} · "
          "<a href='#options'>every option</a></div>")
    p("</header>")

    # The navigation bar: every part of the report, with its count, always in view
    nav = [(f"group-{name}", f"{_GROUP_LABEL[name]} {len(_group(findings, name))}")
           for name in _GROUPS if _group(findings, name)]
    if unknowns(r):
        nav.append(("unknown", f"Unknown {len(unknowns(r))}"))
    if not_applicable(r):
        nav.append(("not-applicable", f"Not applicable {len(not_applicable(r))}"))
    if cmp is not None:
        nav.append(("changes", "Changes"))
    # Each extension's entries are set apart: they count its own items (a finding
    # and the guideline check it measures are two entries, in two parts)
    SEP = ("", "")
    for ext in r.extensions.values():
        entries_of = ext.html_nav(r)
        if entries_of:
            nav += [SEP, *entries_of, SEP]
    if entries and sel is not None:
        nav.append(("howto", "How to fix"))
    if r.options:
        nav.append(("options", "Options"))
    nav.append(("details", "Earlier report" if r.recomputed is not None else "Details"))
    shown: list[tuple[str, str]] = []   # no separator first, last or twice
    for x in nav:
        if x != SEP or (shown and shown[-1] != SEP):
            shown.append(x)
    nav = shown[:-1] if shown and shown[-1] == SEP else shown
    p("<nav class='jump'><a href='#top' class='top'>↑ Top</a>"
      + "".join("<span class='sep' aria-hidden='true'></span>" if (a, label) == SEP
                else f"<a href='#{e(a, quote=True)}'>{e(label)}</a>" for a, label in nav)
      + "</nav>")

    def count(n: int, colour: str, label: str, anchor: str, shape: str | None = None) -> str:
        text = f"{mark(colour, shape)}{n} {label}"
        return (f"<a class='count' href='#{anchor}'>{text}</a>" if n
                else f"<span class='count'>{text}</span>")
    p("<section class='verdict'>"
      + (f"<span class='pill {v.colour}'>{mark(v.colour)}{e(v.label)}</span>"
         if _has_verdict(r, findings)
         else f"<span class='pill grey'>{mark('grey', '?')}Unknown</span>")
      + "<div class='counts'>"
      + count(c[Severity.MUST], "red", "must change", "group-red")
      + count(c[Severity.COULD], "orange", "could change", "group-orange")
      + (count(len(_accepted(findings)), "grey", "accepted", "group-accepted")
         if _accepted(findings) else "")
      + count(c[Severity.OK], "green", "OK", "group-green")
      + (count(len(unknowns(r)), "grey", "unknown", "unknown", "?") if unknowns(r) else "")
      + (count(len(not_applicable(r)), "none", "not applicable", "not-applicable", "–")
         if not_applicable(r) else "")
      + "</div></section>")
    for ext in r.extensions.values():
        ext.render_overview(r, HtmlContext(p, number, by_id))

    for name in _GROUPS:
        group = _group(findings, name)
        if not group:
            continue
        p(f"<h2 id='group-{name}' class='{'grey' if name == 'accepted' else name}'>"
          f"{mark('grey' if name == 'accepted' else name)}"
          f"{e(_GROUP_LABEL[name])} <small>{len(group)}</small></h2>")
        for f in group:
            sev = f.severity
            tag = f" {html_tag(sev.colour, sev.colour)}" if f.accepted is not None else ""
            p(f"<div class='card {'grey' if f.accepted is not None else sev.colour}' "
              f"id='finding-{e(f.id, quote=True)}'>"
              f"<h3>{mark('grey' if f.accepted is not None else sev.colour)}"
              f"{e(f.title)}{tag} <code class='fid'>{e(f.id)}</code></h3>")
            if f.accepted is not None:
                p(f"<p class='accepted'><b>Accepted risk:</b> {e(f.accepted.describe())}</p>")
            if f.acceptance_note:
                p(f"<p class='accepted'>{html_tag('orange', 'acceptance')} "
                  f"{e(f.acceptance_note)}</p>")
            if f.detail:
                p(f"<p>{md(f.detail)}</p>")
            if f.evidence and sev != Severity.OK:
                p("<ul>" + "".join(f"<li>{e(x)}</li>" for x in f.evidence) + "</ul>")
            if f.fix:
                p(f"<div class='fix'><b>Fix:</b>{md(f.fix)}</div>")
            for fx in f.product_fixes:
                n = number[fx.key()]
                tag = "Also check" if fx.inherited else "How to fix"
                p(f"<div class='pref'>{tag} <a href='#fix-{n}'>#{n} {e(fx.title)}</a></div>")
            if sev != Severity.OK and f.accepted is None:
                p(f"<p class='hint'>To accept this risk instead, until a date: a "
                  f"<code>[findings.\"{e(f.id)}\"]</code> table (the --attest file)</p>")
            if sev != Severity.OK:
                for ext in r.extensions.values():
                    p(ext.finding_html(r, f, HtmlContext(p, number, by_id)))
            p("</div>")

    if cmp is not None:
        p(f"<h2 id='changes'>Changes since baseline <small>{e(cmp.baseline)}</small></h2>"
          "<div class='card'>")
        for warning in cmp.warnings:
            p(f"<p>{html_tag('orange', 'warning')} {e(warning)}</p>")
        rows = [(label, ch) for label, items in (
            ("fixed", cmp.fixed), ("improved", cmp.improved), ("worse", cmp.worse),
            ("unchanged", cmp.unchanged), ("new check", cmp.new_checks),
            ("not re-checked", cmp.not_rechecked),
            ("acceptance ended", cmp.no_longer_accepted), ("accepted", cmp.accepted))
            for ch in items]
        colour = {"fixed": "green", "improved": "green", "worse": "red",
                  "unchanged": "orange", "new check": "orange", "not re-checked": "none",
                  "acceptance ended": "red", "accepted": "none"}
        if rows:
            p("<table><tr><th>Change</th><th>Finding</th><th>Before</th><th>Now</th></tr>")
            for label, ch in rows:
                note = f"<br><small>{e(ch.note)}</small>" if ch.note else ""
                p(f"<tr><td>{html_tag(colour[label], label)}</td><td>{e(ch.title)}{note}</td>"
                  f"<td>{e(_before(ch, label))}</td><td>{e(ch.after or 'not re-checked')}</td></tr>")
            p("</table>")
        else:
            p("<p>No red or orange findings, before or now.</p>")
        for changes in cmp.extensions.values():
            changes.render_html(HtmlContext(p, {}, by_id))
        p("</div>")

    if unknowns(r):
        p(f"<h2 id='unknown' class='grey'>{mark('grey', '?')}Unknown</h2>")
        for u in unknowns(r):
            p(f"<div class='card grey'><h3>{mark('grey', '?')}{e(u.title)}</h3><p>{e(u.detail)}</p></div>")
    if not_applicable(r):
        p(f"<h2 id='not-applicable' class='grey'>{mark('none', '–')}Not applicable "
          f"<small>{len(not_applicable(r))}</small></h2>")
        for n in not_applicable(r):
            p(f"<div class='card none' id='finding-{e(n.id, quote=True)}'><h3>"
              f"{mark('none', '–')}{e(n.title)} <code class='fid'>{e(n.id)}</code></h3>"
              f"<p>{e(n.detail)}</p></div>")

    for ext in r.extensions.values():
        ext.render_html(r, HtmlContext(p, number, by_id))

    if entries and sel is not None:
        p(f"<h2 id='howto' class='howto'>How to fix on {e(sel.label)}</h2>")
        for n, fx, fs in entries:
            worst = max(f.severity for f in fs)
            p(f"<div class='card howto {worst.colour}' id='fix-{n}'>")
            meta = []
            if fx.applies_to:
                meta.append(e(fx.applies_to))
            if fx.inherited:
                meta.append(f"from {e(fx.product_name)}")
            p(f"<h3>#{n} {e(fx.title)}"
              + (f" <small>{' · '.join(meta)}</small>" if meta else "") + "</h3>")
            p("<p class='resolves'>Resolves: " + " ".join(
                sev_tag(f.severity.colour, f.title) for f in fs) + "</p>")
            if fx.file:
                p(f"<p><b>File:</b> <code>{e(fx.file)}</code></p>")
            if fx.steps:
                p(f"<p>{md(fx.steps)}</p>")
            if fx.snippet:
                p(f"<pre><code class='lang-{e(fx.lang or 'text')}'>{e(fx.snippet)}</code></pre>")
            if fx.notes:
                p(f"<p class='note'><b>Note:</b> {md(fx.notes)}</p>")
            links = "<br>".join(web_link(src) for src in fx.sources)
            label = "Source" if len(fx.sources) == 1 else "Sources"
            p(f"<p class='src'>{label}: {links}</p></div>")

    if r.options:
        p("<h2 id='options'>Run options</h2><table><tr><th>Option</th><th>Value</th>"
          "<th>From</th></tr>")
        for o in r.options:
            p(f"<tr><td class='mono'>{e(o.name)}</td><td>{e(o.value)}</td>"
              f"<td>{e(o.source)}</td></tr>")
        p("</table>")
    p("<h2 id='details'>Details</h2>")
    if r.recomputed is not None:
        rc = r.recomputed
        earlier = (file_link(rc.html, "the earlier HTML report") if rc.html is not None
                   else "the earlier report")
        p(f"<p class='recomputed'>Recomputed: what was measured (protocols, cipher suites, "
          f"certificates, headers, probes) is in {earlier}, from the scan of "
          f"{r.started:%Y-%m-%d %H:%M} UTC. JSON: <code>{e(rc.path)}</code> "
          f"(SHA-256 <code>{e(rc.sha256)}</code>).</p>")
        for note in r.notes:
            p(f"<p>{e(note)}</p>")
        p(f"<footer>Recomputed by {e(_tool(r)[0])} from an earlier report: the results are "
          "what the server accepted at the time of that scan.</footer></main></body></html>")
        return "".join(parts)
    if r.protocols:
        p("<h4>Protocols</h4><table><tr><th>Version</th><th>Status</th></tr>")
        for ver, ok in sorted(r.protocols.items(), reverse=True):
            if ok:
                tag = html_tag("red", "enabled (deprecated)") if ver < 0x0303 else html_tag("green", "enabled")
            else:
                tag = html_tag("none", "disabled")
            p(f"<tr><td>{e(version_name(ver))}</td><td>{tag}</td></tr>")
        p("</table>")

    for ver, cs in sorted(r.ciphers.items(), reverse=True):
        note = _order_note(r, ver)
        p(f"<h4>Cipher suites: {e(version_name(ver))} <small>{e(note)}</small></h4>")
        p("<table><tr><th>Code</th><th>Suite</th><th>Forward secrecy</th><th>Strength</th></tr>")
        for ciph in _display_order(r, ver):
            p(f"<tr><td class='mono'>0x{ciph.code:04X}</td><td class='mono'>{e(ciph.name)}</td>"
              f"<td>{'yes' if ciph.forward_secret else 'no'}</td>"
              f"<td>{html_tag(_STRENGTH_COLOUR[ciph.strength], str(ciph.strength))}</td></tr>")
        p("</table>")

    if "groups" in r.sections:
        p("<h4>Key exchange groups <small>TLS 1.3</small></h4>")
        if not r.tls13:
            p("<p>Not tested: TLS 1.3 is not supported.</p>")
        else:
            p("<table><tr><th>Group</th><th>Type</th><th>Supported</th></tr>")
            for code, ok in r.groups.items():
                g = GROUPS_BY_CODE[code]
                if not g.pqc:
                    kind = "classical"
                elif g.name.startswith("MLKEM"):
                    kind = "post-quantum (pure ML-KEM)"
                else:
                    kind = "post-quantum hybrid"
                if g.obsolete:
                    kind += " (obsolete draft)"
                if ok:
                    tag = html_tag("orange" if g.obsolete else "green", "yes")
                else:
                    tag = html_tag("none", "no")
                p(f"<tr><td class='mono'>{e(g.name)} <small>0x{code:04X}</small></td>"
                  f"<td>{e(kind)}</td><td>{tag}</td></tr>")
            p("</table>")

    if r.dh_bits:
        colour = "red" if r.dh_bits < 2048 else "green"
        p(f"<h4>DHE parameters</h4><p>{html_tag(colour, f'{r.dh_bits} bits')}</p>")

    rows = _cert_rows(r)
    if rows is not None:
        p("<h4>Certificate</h4><table><tr><th>Field</th><th>Value</th></tr>")
        for label, value in rows:
            mono = " class='mono'" if label in ("Serial", "SHA-256", "Alt names") else ""
            p(f"<tr><td>{e(label)}</td><td{mono}>{e(value)}</td></tr>")
        p("</table>")

    if r.http is not None and not r.http.error:
        p(f"<h4>HTTP response to GET / <small>{e(r.http.status)}</small></h4>")
        if r.http.headers:
            p("<table><tr><th>Header</th><th>Value</th></tr>")
            for k, v in r.http.headers:
                p(f"<tr><td class='mono'>{e(k)}</td><td class='mono'>{e(v)}</td></tr>")
            p("</table>")
        else:
            p("<p>No Server, X-Powered-By or X-AspNet* headers.</p>")
        p(f"<p>Strict-Transport-Security: <code>{e(_hsts_line(r.http))}</code></p>")

    for note in r.notes:
        p(f"<p>{e(note)}</p>")

    p("<footer>Generated by tlsscan. Results reflect what the server accepted from this "
      "vantage point at scan time; load balancers may route other clients to differently "
      "configured backends.</footer></main></body></html>")
    return "".join(parts)
