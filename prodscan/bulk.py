"""Run a fleet inventory: scan every target of every selected system, write one set
of reports per target and a fleet summary (summary.json, index.html, and a table on
stdout), each run in its own directory. Also the dry run, which sends nothing."""

from __future__ import annotations

import html
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from tlsscan import __version__ as tlsscan_version
from tlsscan.cli import TESTS
from tlsscan.compare import CompareError, Comparison, compare, load_baseline
from tlsscan.findings import Finding, evaluate
from tlsscan.kb import Selection, annotate
from tlsscan.report import CSS, html_tag, render_html, to_json
from tlsscan.scanner import ScanError, Scanner, ScanResult

from . import __version__
from .compare import compare_checks, finding_changes
from .completion import FAILED, TO_DO, Completion
from .findings import CONFIG, NAME, PROD_FINDING_SECTIONS, PRODSETUP
from .inventory import RUN_NAME, Inventory, InvTarget, System, prober_of, sections_of
from .kb import ProdKB
from .prodsetup import contacts
from .run import (
    EXIT_ERROR,
    ProbeOptions,
    config_age_days,
    expected_offset,
    outcome,
)
from .run import scan as run_scan

VERDICT = {0: "green", 1: "orange", 2: "red", 3: "unknown"}
_RANK = {"green": 0, "orange": 1, "red": 2, "unknown": 3, "error": 4}


@dataclass
class TargetRun:
    target: InvTarget
    result: ScanResult | None = None
    findings: list[Finding] = field(default_factory=list)
    selection: Selection | None = None
    code: int = EXIT_ERROR
    error: str | None = None
    reports: dict[str, str] = field(default_factory=dict)  # format -> path in the run dir
    baseline: str | None = None                            # the earlier report compared
    cmp: Comparison | None = None

    @property
    def verdict(self) -> str:
        return "error" if self.error else VERDICT[self.code]


@dataclass
class SystemRun:
    system: System
    targets: list[TargetRun] = field(default_factory=list)
    comp: Completion | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def code(self) -> int:
        if self.errors or any(t.error for t in self.targets):
            return EXIT_ERROR
        return max((t.code for t in self.targets), default=EXIT_ERROR)

    @property
    def verdict(self) -> str:
        if self.errors or any(t.error for t in self.targets):
            return "error"
        return max((t.verdict for t in self.targets), key=_RANK.__getitem__, default="unknown")

    def changes(self) -> dict | None:
        """Since the previous run: findings fixed and worse over the targets, and the
        production-setup checks that progressed or regressed."""
        cmps = [t.cmp for t in self.targets if t.cmp is not None]
        if not cmps:
            return None
        checks = next((c.extensions[NAME].changes for c in cmps if NAME in c.extensions),
                      None) or []
        return {"fixed": sum(len(c.fixed) for c in cmps),
                "worse": sum(len(c.worse) for c in cmps),
                "progress": sum(c.kind == "progress" for c in checks),
                "regress": sum(c.kind == "regress" for c in checks)}


# --- writing ---------------------------------------------------------------------


def write_atomic(path: Path, text: str) -> None:
    """Write through a temporary file in the same directory, then rename: a reader
    never sees a half-written report."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def previous_runs(inv: Inventory, current: str) -> list[Path]:
    """Earlier run directories, latest first."""
    if not inv.runs_dir.is_dir():
        return []
    runs = [d for d in inv.runs_dir.iterdir()
            if d.is_dir() and RUN_NAME.fullmatch(d.name) and d.name < current]
    return sorted(runs, key=lambda d: d.name, reverse=True)


# The findings the configuration review evaluates: the review is the system's, and
# goes with whichever target is reached first
_REVIEWED = frozenset(fid for fid, sections in PROD_FINDING_SECTIONS.items()
                      if CONFIG in sections)


def reviewed_before(baselines: list[dict]) -> set[str]:
    """The ids of the findings that a previous report of the system evaluated with
    the configuration review, whichever of its targets carried it. The reports are
    files from earlier runs: any other shape counts as nothing reviewed."""
    out: set[str] = set()
    for b in baselines:
        sections = b.get("sections")
        if not (isinstance(sections, list) and CONFIG in sections):
            continue
        out.update(f["id"] for f in b.get("findings", []) if isinstance(f, dict)
                   and f.get("id") in _REVIEWED and f.get("severity") is not None)
    return out


def find_baseline(rel: str, runs: list[Path]) -> Path | None:
    for d in runs:
        f = d / f"{rel}.json"
        if f.is_file():
            return f
    return None


# --- one system --------------------------------------------------------------------


def run_system(s: System, kb: ProdKB, inv: Inventory, run_dir: Path,
               runs: list[Path], log=None) -> SystemRun:
    log = log or (lambda _msg: None)
    out = SystemRun(s)
    opts = ProbeOptions(outside=s.outside, port_offset=s.port_offset,
                        offset_from="the inventory", try_credentials=s.try_credentials)
    evidence = []
    config_attached = False
    for t in s.targets:
        tr = TargetRun(t)
        out.targets.append(tr)
        log(f"{s.name}: scanning {t.target}")
        try:
            scanner = Scanner(t.target.host, t.target.port, sni=t.sni, timeout=s.timeout,
                              workers=s.workers, cafile=s.cafile, scheme=t.target.scheme.name)
            # The configuration review goes with the first target that is reached
            tr.result = run_scan(scanner, sections_of(s, t), s.prod, opts, timeout=s.timeout,
                                 workers=s.workers, with_config=not config_attached)
        except ScanError as e:
            tr.error = str(e)
            log(f"{s.name}: {t.target}: {e}")
            continue
        ext = tr.result.extensions.get(NAME)
        config_attached = config_attached or (ext is not None and ext.config is not None)
        tr.findings = evaluate(tr.result)
        if s.product is not None:
            tr.selection = kb.select(s.product_arg(t), t.target.port)
            annotate(tr.findings, kb.tls, tr.selection)
        if s.prod is not None:
            evidence.append(s.prod.evidence_of(tr.result, tr.findings, tr.selection))
        tr.code = outcome(tr.result, tr.findings)
    if s.prod is not None and evidence:
        out.comp = s.prod.complete(evidence, [tr.result for tr in out.targets
                                              if tr.result is not None])

    compared: list[tuple[TargetRun, dict]] = []
    previous: list[dict] = []  # the latest earlier report of each target, reached now or not
    for tr in out.targets if inv.compare == "previous" else []:
        path = find_baseline(tr.target.report, runs)
        if path is None:
            continue
        try:
            baseline = load_baseline(path)
        except CompareError as e:
            if tr.result is not None:
                out.errors.append(f"{tr.target.url}: previous report: {e}")
            continue
        previous.append(baseline)
        if tr.result is None:
            continue
        try:
            tr.baseline = str(path)
            tr.cmp = compare(baseline, path, tr.result, tr.findings)
            compared.append((tr, baseline))
        except CompareError as e:
            out.errors.append(f"{tr.target.url}: previous report: {e}")
    if out.comp is not None:
        # The targets share one completion: a check failed only through new evidence
        # on one target and through a worse finding on another regressed. A finding of
        # the configuration review is new on a target whose previous report did not
        # carry the review, but not to the system if another target's did.
        new_checks, worse = finding_changes(tr.cmp for tr, _ in compared)
        worse |= reviewed_before(previous) & new_checks
        for tr, baseline in compared:
            part = tr.cmp.extensions.get(NAME)
            if part is not None:  # its warnings were given with the first comparison
                part.changes = compare_checks(baseline, out.comp, [], new_checks, worse)
    for tr in out.targets:
        if tr.result is None:
            continue
        for fmt in inv.formats:
            rel = f"{tr.target.report}.{fmt}"
            if fmt == "json":
                text = json.dumps(to_json(tr.result, tr.findings, tr.selection, tr.cmp),
                                  indent=2)
            else:
                text = render_html(tr.result, tr.findings, tr.selection, tr.cmp)
            try:
                write_atomic(run_dir / rel, text)
            except OSError as e:
                out.errors.append(f"cannot write {rel}: {e.strerror}")
                continue
            tr.reports[fmt] = rel
    log(f"{s.name}: {out.verdict}")
    return out


# --- the fleet ----------------------------------------------------------------------


@dataclass
class FleetRun:
    inventory: Inventory
    run_dir: Path
    started: datetime
    finished: datetime | None = None
    systems: list[SystemRun] = field(default_factory=list)

    @property
    def code(self) -> int:
        """The worst verdict, or 3 if any system could not be concluded: a partial
        fleet never passes."""
        codes = [s.code for s in self.systems]
        return EXIT_ERROR if not codes or EXIT_ERROR in codes else max(codes)


def run_fleet(inv: Inventory, systems: list[System], kb: ProdKB, *,
              parallel: int | None = None, log=None, now: datetime | None = None) -> FleetRun:
    started = now or datetime.now(UTC)
    run_dir = inv.run_dir(started)
    run_dir.mkdir(parents=True, exist_ok=False)  # never write into an earlier run
    runs = previous_runs(inv, run_dir.name)
    fleet = FleetRun(inv, run_dir, started)

    def one(s: System) -> SystemRun:
        try:
            return run_system(s, kb, inv, run_dir, runs, log)
        except Exception as e:  # noqa: BLE001 - one system's bug must not stop the others
            failed = SystemRun(s)
            failed.errors.append(f"internal error: {type(e).__name__}: {e}")
            return failed

    with ThreadPoolExecutor(max(1, parallel or inv.parallel)) as pool:
        fleet.systems = list(pool.map(one, systems))
    fleet.finished = datetime.now(UTC)
    write_atomic(run_dir / "summary.json", json.dumps(summary(fleet), indent=2))
    write_atomic(run_dir / "index.html", render_index(fleet))
    return fleet


def _completion_json(comp: Completion | None) -> dict | None:
    if comp is None:
        return None
    return {"summary": comp.summary(),
            "failed": [c.check.id for c in comp.with_status(FAILED)],
            "to_do": [c.check.id for c in comp.with_status(TO_DO)]}


def summary(fleet: FleetRun) -> dict:
    return {
        "tool": {"name": "prodscan", "version": __version__, "tlsscan": tlsscan_version},
        "inventory": fleet.inventory.path,
        "run": fleet.run_dir.name,
        "run_dir": str(fleet.run_dir),
        "started": fleet.started.isoformat(),
        "finished": fleet.finished.isoformat() if fleet.finished else None,
        "exit_code": fleet.code,
        "systems": [{
            "name": sr.system.name, "product": sr.system.product, "tags": sr.system.tags,
            "deployment": sr.system.deployment, "verdict": sr.verdict, "exit_code": sr.code,
            "errors": sr.errors, "warnings": sr.system.warnings,
            "targets": [{"url": str(t.target.target), "component": t.target.component,
                         "verdict": t.verdict, "exit_code": t.code, "error": t.error,
                         "reports": t.reports, "baseline": t.baseline}
                        for t in sr.targets],
            "completion": _completion_json(sr.comp),
            "changes": sr.changes(),
        } for sr in fleet.systems],
    }


def _done(comp: Completion | None) -> str:
    if comp is None:
        return "-"
    t = comp.summary()["total"]
    return f"{t['done']}/{t['total']}"


def _changes_text(ch: dict | None) -> str:
    if ch is None:
        return "no earlier run"
    parts = [f"{ch['fixed']} fixed", f"{ch['worse']} worse"]
    if ch["progress"] or ch["regress"]:
        parts.append(f"checks +{ch['progress']} -{ch['regress']}")
    return ", ".join(parts)


def render_table(fleet: FleetRun) -> str:
    rows = [(sr.system.name, sr.verdict, _done(sr.comp),
             str(len(sr.comp.with_status(FAILED))) if sr.comp else "-",
             str(len(sr.comp.with_status(TO_DO))) if sr.comp else "-",
             _changes_text(sr.changes())) for sr in fleet.systems]
    head = ("system", "verdict", "done", "failed", "to do", "since the previous run")
    widths = [max(len(r[i]) for r in [head, *rows]) for i in range(len(head))]
    out = [f"prodscan fleet run {fleet.run_dir.name}: {len(fleet.systems)} system"
           f"{'s' if len(fleet.systems) != 1 else ''}, reports in {fleet.run_dir}", ""]
    for r in [head, *rows]:
        out.append("  " + "  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())
    for sr in fleet.systems:
        for t in sr.targets:
            if t.error:
                out.append(f"  {sr.system.name}: {t.target.target}: {t.error}")
        for e in sr.errors:
            out.append(f"  {sr.system.name}: {e}")
        for w in sr.system.warnings:
            out.append(f"  {sr.system.name}: warning: {w}")
    out += ["", f"exit {fleet.code}"
            + (": some systems could not be concluded" if fleet.code == EXIT_ERROR else "")]
    return "\n".join(out)


def render_index(fleet: FleetRun) -> str:
    e = html.escape
    colour = {"green": "green", "orange": "orange", "red": "red", "unknown": "none",
              "error": "none"}
    p = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
         "<meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>prodscan fleet run {e(fleet.run_dir.name)}</title><style>{CSS}</style>"
         "</head><body><main>",
         f"<header><h1>Fleet run {e(fleet.run_dir.name)}</h1><div class='meta'>"
         f"{e(Path(fleet.inventory.path).name)} · {len(fleet.systems)} systems · "
         f"prodscan {__version__} (tlsscan {tlsscan_version})</div></header>",
         "<table><tr><th>System</th><th>Verdict</th><th>Done</th><th>Failed</th>"
         "<th>To do</th><th>Since the previous run</th><th>Reports</th></tr>"]
    for sr in fleet.systems:
        links = " ".join(
            f"<a href='{e(rel, quote=True)}'>{e(t.target.component or str(t.target.target))}"
            f" ({e(fmt)})</a>" for t in sr.targets for fmt, rel in t.reports.items())
        notes = [f"{t.target.target}: {t.error}" for t in sr.targets if t.error] \
            + sr.errors + [f"warning: {w}" for w in sr.system.warnings]
        p.append(f"<tr><td><b>{e(sr.system.name)}</b><br><small>{e(sr.system.product or '')}"
                 f"</small></td><td>{html_tag(colour[sr.verdict], sr.verdict)}</td>"
                 f"<td>{e(_done(sr.comp))}</td>"
                 f"<td>{len(sr.comp.with_status(FAILED)) if sr.comp else '-'}</td>"
                 f"<td>{len(sr.comp.with_status(TO_DO)) if sr.comp else '-'}</td>"
                 f"<td>{e(_changes_text(sr.changes()))}</td><td>{links}"
                 + "".join(f"<br><small>{e(n)}</small>" for n in notes) + "</td></tr>")
    p.append("</table><footer>Generated by prodscan. Each system's reports hold its "
             "findings, fixes and production-setup completion report.</footer>"
             "</main></body></html>")
    return "".join(p)


# --- dry run ------------------------------------------------------------------------


def dry_run(inv: Inventory, systems: list[System], today: date | None = None) -> str:
    """Everything a run would read, contact and write. Sends nothing (not even a DNS
    query) and writes nothing."""
    out = [f"Dry run of {inv.path}: nothing is sent and nothing is written.",
           f"Reports would go to {inv.runs_dir}/<the run's UTC time> "
           f"({', '.join(inv.formats)})"
           + ("; each compared with the same report of the latest earlier run there"
              if inv.compare == "previous" else ""),
           f"Systems scanned at the same time: {inv.parallel}"]
    for s in systems:
        out.append("")
        meta = [x for x in (s.product, s.deployment,
                            f"tags {', '.join(s.tags)}" if s.tags else None) if x]
        out.append(s.name + (f"  ({'; '.join(meta)})" if meta else ""))
        if s.prod is not None and s.prod.config is not None:
            age = config_age_days(s.prod.config, today)
            out.append(f"  reads   {s.config}"
                       + (f" (modified {s.prod.config.modified:%Y-%m-%d}, {age} days ago)"
                          if age is not None else ""))
        if s.attest:
            out.append(f"  reads   {s.attest}")
        for w in s.warnings:
            out.append(f"  warning: {w}")
        # The certificate checks always run: the default-keystore check needs them
        tls = [x for x in TESTS if x in s.tests or x == "certs"]
        for t in s.targets:
            out.append(f"  {t.target}" + (f"  ({t.component})" if t.component else "")
                       + (f"  SNI {t.sni}" if t.sni else ""))
            if tls:
                sections = sections_of(s, t)
                http = " and one GET /" if "http" in sections else ""
                out.append(f"    tests {', '.join(tls)}: TLS handshakes to port "
                           f"{t.target.port}{http} (the host name is resolved when the "
                           "run starts)")
            if PRODSETUP not in sections_of(s, t):
                out.append(f"    probes: probed once for the host, with "
                           f"{prober_of(s, t).target}")
            elif s.prod is not None:
                opts = ProbeOptions(outside=s.outside, port_offset=s.port_offset,
                                    offset_from="the inventory",
                                    try_credentials=s.try_credentials)
                offset, source = expected_offset(s.prod, opts, t.target.port)
                if offset is None:
                    out.append(f"    probes: port offset unknown (the scanned port "
                               f"{t.target.port} is not a product port): 0 is assumed; set "
                               "port_offset or a config copy")
                    offset = 0
                else:
                    out.append(f"    probes: port offset {offset} (from {source})")
                for what, items in contacts(s.prod.profile, t.target.port, offset,
                                            outside=s.outside,
                                            try_credentials=s.try_credentials):
                    out.append(f"      {what}: {', '.join(items)}")
            out.append(f"    writes {', '.join(f'{t.report}.{f}' for f in inv.formats)}")
    return "\n".join(out)


def log_to_stderr(quiet: bool):
    if quiet:
        return None
    return lambda msg: print(f"  {msg}", file=sys.stderr, flush=True)

