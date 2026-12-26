"""Render a scan and its findings: terminal text, JSON and standalone HTML."""

from __future__ import annotations

import html
import re
import shutil
import textwrap

from . import __version__
from .compare import Change, Comparison
from .completion import (
    ATTESTED,
    FAILED,
    NOT_APPLICABLE,
    TO_DO,
    VERIFIED,
    VERIFIED_ATTESTED,
    CheckStatus,
    Completion,
)
from .constants import GROUPS_BY_CODE, Strength, version_name
from .findings import FINDING_IDS, Finding, Severity, unknowns, verdict
from .kb import PROD_SECTIONS, Selection, unique_fixes
from .scanner import ScanResult
from .x509 import CertInfo, matches_hostname

# --- shared helpers ------------------------------------------------------------


def _where(r: ScanResult) -> str:
    if not r.scheme:  # no scan: a review of a configuration copy, or earlier reports
        return f"{r.host} (offline review)" if r.host else "offline review"
    host = f"[{r.host}]" if ":" in r.host else r.host
    return f"{r.scheme}://{host}:{r.port}"


def _has_verdict(r: ScanResult, findings: list[Finding]) -> bool:
    """Whether the findings make a verdict: some were found, or there was a scan and
    nothing was left unknown."""
    return bool(findings) or (bool(r.sections) and not unknowns(r))


def _duration(r: ScanResult) -> str:
    if not r.finished:
        return ""
    return f"{(r.finished - r.started).total_seconds():.1f} s"


def _counts(findings: list[Finding]) -> dict[Severity, int]:
    return {s: sum(f.severity == s for f in findings) for s in Severity}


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
            cmp: Comparison | None = None, comp: Completion | None = None) -> dict:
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
        "tool": {"name": "tlsscan", "version": __version__},
        "target": {"scheme": r.scheme, "host": r.host, "port": r.port, "ip": r.ip, "sni": r.sni,
                   "product": product},
        "started": r.started.isoformat(),
        "finished": r.finished.isoformat() if r.finished else None,
        "sections": sorted(r.sections),
        # Finding ids this tlsscan can evaluate, so that a later --compare tells a
        # check this version did not have from a new problem.
        "checks": sorted(FINDING_IDS),
        "verdict": verdict(findings).colour if _has_verdict(r, findings) else "unknown",
        "counts": {**{s.colour: counts[s] for s in Severity}, "unknown": len(unknowns(r))},
        "findings": findings_json,
        "unknown": [u.to_dict() for u in unknowns(r)],
        "product_fixes": [fx.to_dict() for _, fx, _ in entries],
        "comparison": cmp.to_dict() if cmp is not None else None,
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
        "prod_setup": _prod_json(r, comp) if comp is not None else None,
    }


# --- production setup ------------------------------------------------------------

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


def _probes_json(r: ScanResult) -> dict | None:
    pr = r.prod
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


def _prod_json(r: ScanResult, comp: Completion) -> dict:
    cfg = r.config
    return {
        "product": comp.product_id, "name": comp.product_name, "reviewed": comp.reviewed,
        "guidelines": comp.guidelines, "deployment": comp.deployment,
        "outside": r.prod is not None and r.prod.outside,
        "not_applicable_findings": sorted(cfg.not_applicable)
        if cfg is not None and not cfg.error else [],
        "probes": _probes_json(r),
        "config": {"path": cfg.path, "rules": cfg.rules, "modified": _iso(cfg.modified),
                   "offset": cfg.offset, "error": cfg.error, "notes": cfg.notes}
        if cfg is not None else None,
        "summary": comp.summary(),
        "checks": [_check_json(cs) for cs in comp.checks],
        "notes": comp.notes,
    }


def _prod_notes(r: ScanResult, comp: Completion) -> list[str]:
    """What the reader needs to trust the production-setup numbers: where the port
    offset came from, how old the configuration copy is, attestation-file notes."""
    out = []
    if r.prod is not None:
        out += r.prod.notes
    if r.config is not None:
        age = (f", modified {r.config.modified:%Y-%m-%d}" if r.config.modified else "")
        out.append(f"configuration reviewed: {r.config.path}{age}")
        out += r.config.notes
    return out + comp.notes


def _failed_lines(cs: CheckStatus, by_id: dict[str, Finding], number: dict) -> list[str]:
    """One line per red or orange finding behind a failed check, with its fixes."""
    out = []
    for m in cs.measured:
        if m.severity is None or m.severity == Severity.OK:
            continue
        line = f"{m.finding}: {m.severity.colour}"
        if m.source and m.source != "this scan":
            line += f" (from {m.source})"
        f = by_id.get(m.finding) if m.source == "this scan" else None
        nums = sorted({number[fx.key()] for fx in f.product_fixes}) if f else []
        if nums:
            line += "; how to fix: " + ", ".join(f"#{n}" for n in nums)
        out.append(line)
    return out


# --- Terminal ------------------------------------------------------------------


class _Style:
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
            return self.sev(sev, {Severity.MUST: "●", Severity.COULD: "●", Severity.OK: "✓"}[sev])
        return {Severity.MUST: "[MUST]", Severity.COULD: "[COULD]", Severity.OK: "[OK]"}[sev]


def _cmp_groups(st, cmp: Comparison):
    return [("fixed", cmp.fixed, st.green), ("improved", cmp.improved, st.green),
            ("worse", cmp.worse, st.red), ("unchanged", cmp.unchanged, st.orange),
            ("new check", cmp.new_checks, st.orange),
            ("not re-checked", cmp.not_rechecked, st.dim)]


def _before(ch: Change, label: str) -> str:
    """The baseline's side of a change: a new check was not run in the baseline."""
    return ch.before or ("not checked" if label == "new check" else "new")


def render_text(r: ScanResult, findings: list[Finding], colour: bool, brief: bool = False,
                max_evidence: int = 8, sel: Selection | None = None,
                cmp: Comparison | None = None, comp: Completion | None = None) -> str:
    st = _Style(colour)
    width = min(shutil.get_terminal_size((100, 20)).columns, 110)
    out: list[str] = []
    w = out.append

    def wrap(text: str, indent: str) -> None:
        for line in textwrap.wrap(text, width=width - len(indent)):
            w(indent + line)

    sni = f"  SNI {r.sni}" if r.sni and r.sni != r.host else ""
    w(st.bold(f"tlsscan {__version__}  {_where(r)}") + (st.dim(f"  ({r.ip}){sni}") if r.ip else ""))
    if r.scheme:
        w(st.dim(f"Scanned {r.started:%Y-%m-%d %H:%M} UTC in {_duration(r)}"))
    else:
        w(st.dim(f"Reviewed {r.started:%Y-%m-%d %H:%M} UTC"))
    if sel is not None:
        reviewed = f"  (knowledge base reviewed {sel.product.reviewed})" if sel.product.reviewed else ""
        w(st.dim("Product: ") + sel.label + st.dim(reviewed))
        if sel.note:
            wrap(sel.note, "         ")
    w("")
    entries, number = _numbered_fixes(findings)

    v = verdict(findings)
    c = _counts(findings)
    unk = unknowns(r)
    summary = (f"{c[Severity.MUST]} must change · {c[Severity.COULD]} could change · "
               f"{c[Severity.OK]} OK" + (f" · {len(unk)} unknown" if unk else ""))
    headline = (st.sev(v, st.bold(v.label.upper())) if _has_verdict(r, findings)
                else st.bold("UNKNOWN"))
    w(st.bold("Overall: ") + headline + "   " + summary)

    if cmp is not None:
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
        if not any(items for _, items, _ in _cmp_groups(st, cmp)):
            w(st.dim("  no red or orange findings, before or now"))
        if cmp.prod_checks:
            paint = {"progress": st.green, "regress": st.red, "changed": st.orange}
            for ch in cmp.prod_checks:
                arrow = (f"{STATUS_LABEL.get(ch.before, 'not listed') if ch.before else 'not listed'}"
                         f" → {STATUS_LABEL[ch.after]}")
                w(f"  {paint[ch.kind](f'check {ch.kind:<10}')}{ch.title}  "
                  + st.dim(f"({ch.id}: {arrow})"))
        elif cmp.prod_checks is not None:
            w(st.dim("  production setup: no check changed status"))

    for sev in (Severity.MUST, Severity.COULD, Severity.OK):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        w("")
        w(st.sev(sev, st.bold(sev.label.upper())))
        for f in group:
            w(f"  {st.badge(sev)} {st.bold(f.title) if sev != Severity.OK else f.title}")
            if sev == Severity.OK and brief:
                continue
            if f.detail:
                wrap(f.detail, "      ")
            if f.evidence and sev != Severity.OK:
                shown = f.evidence[:max_evidence]
                for e in shown:
                    w(st.dim("      - ") + e)
                if len(f.evidence) > len(shown):
                    w(st.dim(f"      … and {len(f.evidence) - len(shown)} more"))
            if f.fix:
                wrap("Fix: " + f.fix, "      ")
            for fx in f.product_fixes:
                tag = "also check" if fx.inherited else "how to fix"
                w("      " + st.bold(f"→ {tag} #{number[fx.key()]}: ") + fx.title)

    if unk:
        w("")
        w(st.bold("UNKNOWN"))
        for u in unk:
            w(f"  {'?' if st.on else '[?]'} {u.title}")
            wrap(u.detail, "      ")

    if comp is not None:
        _prod_text(w, wrap, st, r, comp, {f.id: f for f in findings}, number, brief)

    if entries and sel is not None:
        w("")
        w(st.bold(f"HOW TO FIX ON {sel.label.upper()}"))
        for n, fx, fs in entries:
            w("")
            origin = f"from {fx.product_name}" if fx.inherited else ""
            head = f"  #{n} {fx.title}"
            w(st.bold(head) + (st.dim(f"  [{fx.applies_to}]") if fx.applies_to else "")
              + (st.dim(f"  ({origin})") if origin else ""))
            worst = max(f.severity for f in fs)
            w("     " + st.sev(worst, f"Resolves ({worst.label.lower()}):"))
            for f in fs:
                w("       - " + f.title)
            if fx.file:
                w("     " + st.dim("File: ") + fx.file)
            if fx.steps:
                wrap(fx.steps, "     ")
            if fx.snippet:
                w("")
                for line in fx.snippet.splitlines():
                    w("       " + st.green(line))
                w("")
            if fx.notes:
                wrap("Note: " + fx.notes, "     ")
            w("     " + st.dim("Source: " + fx.source))

    if brief:
        return "\n".join(out)

    if r.protocols:
        w("")
        w(st.bold("PROTOCOLS"))
        for ver, ok in sorted(r.protocols.items(), reverse=True):
            deprecated = ver < 0x0303
            if ok:
                mark = st.red("yes") if deprecated else st.green("yes")
            else:
                mark = st.dim("no")
            w(f"  {version_name(ver):<9} {mark}")

    if r.ciphers:
        w("")
        w(st.bold("CIPHER SUITES"))
        for ver, cs in sorted(r.ciphers.items(), reverse=True):
            note = _order_note(r, ver)
            w(f"  {st.bold(version_name(ver))}" + (st.dim(f"  ({note})") if note else ""))
            for ciph in _display_order(r, ver):
                w(f"    {st.strength(ciph.strength, f'{ciph.strength:<9}')}"
                  f"{st.dim(f'0x{ciph.code:04X}')}  {ciph.name}")

    if "groups" in r.sections:
        w("")
        w(st.bold("KEY EXCHANGE GROUPS (TLS 1.3)"))
        if not r.tls13:
            w(st.dim("  not tested: TLS 1.3 is not supported"))
        for code, ok in r.groups.items():
            g = GROUPS_BY_CODE[code]
            tag = " PQC" if g.pqc else ""
            if g.obsolete:
                tag += " (obsolete draft)"
            mark = st.green("yes") if ok else st.dim("no")
            w(f"  {g.name:<24}{mark:<3}{st.dim(tag)}")
        pqc = [GROUPS_BY_CODE[g].name for g, ok in r.groups.items()
               if ok and GROUPS_BY_CODE[g].pqc and not GROUPS_BY_CODE[g].obsolete]
        if r.tls13:
            w("")
            w(st.bold("  PQC key exchange: ")
              + (st.green(f"YES ({', '.join(pqc)})") if pqc else st.orange("NO")))

    if r.dh_bits:
        w("")
        w(st.bold("DHE PARAMETERS") + f"  {r.dh_bits} bits")

    rows = _cert_rows(r)
    if rows is not None:
        w("")
        w(st.bold("CERTIFICATE"))
        width = max(len(label) for label, _ in rows)
        for label, value in rows:
            w(f"  {label:<{width}} {value}")

    if r.http is not None and not r.http.error:
        w("")
        w(st.bold("HTTP RESPONSE TO GET /") + f"  {r.http.status}")
        for k, v in r.http.headers:
            w(f"  {k}: {v}")
        if not r.http.headers:
            w(st.dim("  no Server, X-Powered-By or X-AspNet* headers"))
        w(f"  Strict-Transport-Security: {_hsts_line(r.http)}")

    for note in r.notes:
        w("")
        wrap(note, "")
    return "\n".join(out)


def _prod_text(w, wrap, st, r: ScanResult, comp: Completion, by_id: dict, number: dict,
               brief: bool) -> None:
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

    notes = _prod_notes(r, comp)
    if notes and not brief:
        w("")
        for note in notes:
            wrap(note, "  ")


# --- HTML ----------------------------------------------------------------------

_CSS = """
:root{--red:#c62828;--red-bg:#fdecea;--orange:#d9670b;--orange-bg:#fff3e6;
--green:#2e7d32;--green-bg:#edf7ed;--ink:#1d1d1f;--muted:#6e6e73;--line:#e3e3e8;--bg:#f6f6f8}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
color:var(--ink);background:var(--bg)}
main{max-width:960px;margin:0 auto;padding:32px 24px 64px}
header h1{font-size:26px;margin:0 0 4px}
header .meta{color:var(--muted);font-size:13px}
.verdict{display:flex;align-items:center;gap:20px;flex-wrap:wrap;margin:24px 0 8px;padding:20px 24px;
border-radius:12px;background:#fff;border:1px solid var(--line)}
.pill{font-weight:700;font-size:18px;padding:6px 16px;border-radius:999px;color:#fff}
.pill.red{background:var(--red)}.pill.orange{background:var(--orange)}.pill.green{background:var(--green)}
.counts{display:flex;gap:18px;font-size:14px}
.counts span{display:inline-flex;align-items:center;gap:6px}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.dot.red{background:var(--red)}.dot.orange{background:var(--orange)}.dot.green{background:var(--green)}
h2{font-size:18px;margin:36px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h2.red{color:var(--red)}h2.orange{color:var(--orange)}h2.green{color:var(--green)}
.card{background:#fff;border:1px solid var(--line);border-left:5px solid;border-radius:8px;
padding:14px 18px;margin:10px 0;break-inside:avoid}
.card.red{border-left-color:var(--red)}.card.orange{border-left-color:var(--orange)}
.card.green{border-left-color:var(--green);padding:10px 18px}
.card.grey{border-left-color:#8e8e93}.pill.grey{background:#8e8e93}h2.grey{color:#636366}.dot.grey{background:#8e8e93}
.card h3{margin:0;font-size:15px}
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
.card .note{color:#3a3a3c;font-size:13.5px}.card .src{font-size:12.5px;color:var(--muted);word-break:break-all}
.card .src a{color:var(--muted)}
h4{margin:18px 0 6px;font-size:14px}h4 small{color:var(--muted);font-weight:400}
.bar{display:flex;height:8px;min-width:120px;border-radius:4px;overflow:hidden;background:#e9e9ee}
.bar i{display:block}.bar i.done{background:var(--green)}.bar i.failed{background:var(--red)}
.card .cmd{font-size:13px;margin-top:6px}.card .cmd b{margin-right:4px}
footer{margin-top:40px;color:var(--muted);font-size:12px}
@media print{body{background:#fff}main{padding:0}.verdict,.card,table{border-color:#ccc}
h2{break-after:avoid}.card pre{white-space:pre-wrap;word-break:break-all}}
"""

_STRENGTH_COLOUR = {Strength.INSECURE: "red", Strength.WEAK: "orange", Strength.STRONG: "green"}


def _md(text: str) -> str:
    """Escape, then turn `code` spans into <code>."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(text))


def _tag(colour: str, text: str) -> str:
    return f'<span class="tag {colour}">{html.escape(text)}</span>'


def render_html(r: ScanResult, findings: list[Finding], sel: Selection | None = None,
                cmp: Comparison | None = None, comp: Completion | None = None) -> str:
    e = html.escape
    entries, number = _numbered_fixes(findings)
    v = verdict(findings)
    c = _counts(findings)
    parts: list[str] = []
    p = parts.append

    p("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    p("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    p(f"<title>TLS report: {e(_where(r))}</title><style>{_CSS}</style></head><body><main>")

    sni = f" · SNI {e(r.sni)}" if r.sni and r.sni != r.host else ""
    if r.scheme:
        p(f"<header><h1>TLS report: {e(_where(r))}</h1>"
          f"<div class='meta'>IP {e(r.ip)}{sni} · scanned {r.started:%Y-%m-%d %H:%M} UTC "
          f"({_duration(r)}) · tlsscan {__version__}</div>")
    else:
        p(f"<header><h1>TLS report: {e(_where(r))}</h1>"
          f"<div class='meta'>reviewed {r.started:%Y-%m-%d %H:%M} UTC · "
          f"tlsscan {__version__}</div>")
    if sel is not None:
        reviewed = f" · knowledge base reviewed {e(sel.product.reviewed)}" if sel.product.reviewed else ""
        p(f"<div class='meta'>Product: <b>{e(sel.label)}</b>{reviewed}</div>")
        if sel.note:
            p(f"<div class='meta'>{e(sel.note)}</div>")
    p("</header>")

    p("<section class='verdict'>"
      + (f"<span class='pill {v.colour}'>{e(v.label)}</span>" if _has_verdict(r, findings)
         else "<span class='pill grey'>Unknown</span>")
      + "<div class='counts'>"
      f"<span><i class='dot red'></i>{c[Severity.MUST]} must change</span>"
      f"<span><i class='dot orange'></i>{c[Severity.COULD]} could change</span>"
      f"<span><i class='dot green'></i>{c[Severity.OK]} OK</span>"
      + (f"<span><i class='dot grey'></i>{len(unknowns(r))} unknown</span>" if unknowns(r) else "")
      + "</div></section>")

    for sev in (Severity.MUST, Severity.COULD, Severity.OK):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        p(f"<h2 class='{sev.colour}'>{e(sev.label)}</h2>")
        for f in group:
            p(f"<div class='card {sev.colour}'><h3>{e(f.title)}</h3>")
            if f.detail:
                p(f"<p>{_md(f.detail)}</p>")
            if f.evidence and sev != Severity.OK:
                p("<ul>" + "".join(f"<li>{e(x)}</li>" for x in f.evidence) + "</ul>")
            if f.fix:
                p(f"<div class='fix'><b>Fix:</b>{_md(f.fix)}</div>")
            for fx in f.product_fixes:
                n = number[fx.key()]
                tag = "Also check" if fx.inherited else "How to fix"
                p(f"<div class='pref'>{tag} <a href='#fix-{n}'>#{n} {e(fx.title)}</a></div>")
            p("</div>")

    if cmp is not None:
        p(f"<h2>Changes since baseline <small>{e(cmp.baseline)}</small></h2><div class='card'>")
        for warning in cmp.warnings:
            p(f"<p>{_tag('orange', 'warning')} {e(warning)}</p>")
        rows = [(label, ch) for label, items in (
            ("fixed", cmp.fixed), ("improved", cmp.improved), ("worse", cmp.worse),
            ("unchanged", cmp.unchanged), ("new check", cmp.new_checks),
            ("not re-checked", cmp.not_rechecked)) for ch in items]
        colour = {"fixed": "green", "improved": "green", "worse": "red",
                  "unchanged": "orange", "new check": "orange", "not re-checked": "none"}
        if rows:
            p("<table><tr><th>Change</th><th>Finding</th><th>Before</th><th>Now</th></tr>")
            for label, ch in rows:
                p(f"<tr><td>{_tag(colour[label], label)}</td><td>{e(ch.title)}</td>"
                  f"<td>{e(_before(ch, label))}</td><td>{e(ch.after or 'not re-checked')}</td></tr>")
            p("</table>")
        else:
            p("<p>No red or orange findings, before or now.</p>")
        if cmp.prod_checks:
            colour = {"progress": "green", "regress": "red", "changed": "orange"}
            p("<h4>Production setup</h4><table><tr><th>Change</th><th>Check</th>"
              "<th>Before</th><th>Now</th></tr>")
            for ch in cmp.prod_checks:
                p(f"<tr><td>{_tag(colour[ch.kind], ch.kind)}</td><td>{e(ch.title)}</td>"
                  f"<td>{e(STATUS_LABEL.get(ch.before, 'not listed') if ch.before else 'not listed')}"
                  f"</td><td>{e(STATUS_LABEL[ch.after])}</td></tr>")
            p("</table>")
        elif cmp.prod_checks is not None:
            p("<p>Production setup: no check changed status.</p>")
        p("</div>")

    if unknowns(r):
        p("<h2 class='grey'>Unknown</h2>")
        for u in unknowns(r):
            p(f"<div class='card grey'><h3>{e(u.title)}</h3><p>{e(u.detail)}</p></div>")

    if comp is not None:
        _prod_html(p, r, comp, {f.id: f for f in findings}, number)

    if entries and sel is not None:
        p(f"<h2 class='howto'>How to fix on {e(sel.label)}</h2>")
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
                f"<span class='tag {f.severity.colour}'>{e(f.title)}</span>" for f in fs) + "</p>")
            if fx.file:
                p(f"<p><b>File:</b> <code>{e(fx.file)}</code></p>")
            if fx.steps:
                p(f"<p>{_md(fx.steps)}</p>")
            if fx.snippet:
                p(f"<pre><code class='lang-{e(fx.lang or 'text')}'>{e(fx.snippet)}</code></pre>")
            if fx.notes:
                p(f"<p class='note'><b>Note:</b> {_md(fx.notes)}</p>")
            p(f"<p class='src'>Source: <a href='{e(fx.source, quote=True)}' rel='noopener noreferrer'>"
              f"{e(fx.source)}</a></p></div>")

    p("<h2>Details</h2>")
    if r.protocols:
        p("<h4>Protocols</h4><table><tr><th>Version</th><th>Status</th></tr>")
        for ver, ok in sorted(r.protocols.items(), reverse=True):
            if ok:
                tag = _tag("red", "enabled (deprecated)") if ver < 0x0303 else _tag("green", "enabled")
            else:
                tag = _tag("none", "disabled")
            p(f"<tr><td>{e(version_name(ver))}</td><td>{tag}</td></tr>")
        p("</table>")

    for ver, cs in sorted(r.ciphers.items(), reverse=True):
        note = _order_note(r, ver)
        p(f"<h4>Cipher suites: {e(version_name(ver))} <small>{e(note)}</small></h4>")
        p("<table><tr><th>Code</th><th>Suite</th><th>Forward secrecy</th><th>Strength</th></tr>")
        for ciph in _display_order(r, ver):
            p(f"<tr><td class='mono'>0x{ciph.code:04X}</td><td class='mono'>{e(ciph.name)}</td>"
              f"<td>{'yes' if ciph.forward_secret else 'no'}</td>"
              f"<td>{_tag(_STRENGTH_COLOUR[ciph.strength], str(ciph.strength))}</td></tr>")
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
                    tag = _tag("orange" if g.obsolete else "green", "yes")
                else:
                    tag = _tag("none", "no")
                p(f"<tr><td class='mono'>{e(g.name)} <small>0x{code:04X}</small></td>"
                  f"<td>{e(kind)}</td><td>{tag}</td></tr>")
            p("</table>")

    if r.dh_bits:
        colour = "red" if r.dh_bits < 2048 else "green"
        p(f"<h4>DHE parameters</h4><p>{_tag(colour, f'{r.dh_bits} bits')}</p>")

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


def _prod_html(p, r: ScanResult, comp: Completion, by_id: dict, number: dict) -> None:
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
                p(f"<p>{_tag('orange', 'conflict')} {e(cs.conflict)}</p>")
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
                    p(f"<p>{_md(cs.reason)}</p>")
                if c.manual:
                    p(f"<p class='cmd'><b>Check:</b>{_md(c.manual)}</p>")
                if c.vm and comp.deployment != "k8s":
                    p(f"<p class='cmd'><b>VM:</b>{_md(c.vm)}</p>")
                if c.k8s and comp.deployment != "vm":
                    p(f"<p class='cmd'><b>Kubernetes:</b>{_md(c.k8s)}</p>")
                if c.applies_if:
                    p(f"<p class='cmd'><b>Applies only if</b>{_md(c.applies_if)}</p>")
                p(source(cs) + "</div>")

    attested = [cs for cs in comp.with_status(ATTESTED, VERIFIED_ATTESTED, NOT_APPLICABLE)
                if cs.attestation is not None]
    if attested:
        p(f"<h4>Attested <small>{len(attested)}</small></h4><table><tr><th>Check</th>"
          "<th>Status</th><th>By</th><th>Date</th><th>Note</th></tr>")
        for cs in attested:
            a = cs.attestation
            p(f"<tr><td>{e(cs.check.title)}</td><td>"
              f"{_tag(_STATUS_COLOUR[cs.status], STATUS_LABEL[cs.status])}</td>"
              f"<td>{e(a.by)}</td><td>{e(_iso(a.date) or '')}</td><td>{e(a.note)}</td></tr>")
        p("</table>")

    verified = comp.with_status(VERIFIED)
    if verified:
        p(f"<h4>Verified <small>{len(verified)}</small></h4><p>"
          + " ".join(_tag("green", cs.check.title) for cs in verified) + "</p>")

    for note in _prod_notes(r, comp):
        p(f"<p class='note'>{e(note)}</p>")
