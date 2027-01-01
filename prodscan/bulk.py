"""Run a fleet inventory: scan every target of every selected system, write one set
of reports per target and a fleet summary (summary.json, index.html, and a table on
stdout), each run in its own directory. Also the dry run, which sends nothing."""

from __future__ import annotations

import html
import io
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from tlsscan import __version__ as tlsscan_version
from tlsscan.cli import TESTS
from tlsscan.compare import CompareError, Comparison, compare, load_baseline
from tlsscan.findings import Finding, evaluate
from tlsscan.kb import Selection, annotate
from tlsscan.output import write_atomic
from tlsscan.progress import Progress, elapsed
from tlsscan.report import CSS, html_tag, render_html, to_json
from tlsscan.scanner import FROM_DEFAULT, ScanError, Scanner, ScanResult

from . import __version__
from .compare import compare_checks, finding_changes
from .completion import ATTESTED, FAILED, RISK_ACCEPTED, TO_DO, Completion
from .findings import CONFIG, NAME, PROD_FINDING_SECTIONS, PRODSETUP
from .inventory import RUN_NAME, Inventory, InvTarget, System, prober_of, sections_of
from .kb import ProdKB
from .prodsetup import USER_AGENT, contacts
from .run import (
    DEFAULT_WORKERS,
    EXIT_ERROR,
    INV_TARGET,
    ProbeOptions,
    config_age_days,
    expected_offset,
    outcome,
    prod_settings,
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
        production-setup checks that progressed, regressed or whose acceptance ended."""
        cmps = [t.cmp for t in self.targets if t.cmp is not None]
        if not cmps:
            return None
        checks = next((c.extensions[NAME].changes for c in cmps if NAME in c.extensions),
                      None) or []
        return {"fixed": sum(len(c.fixed) for c in cmps),
                "worse": sum(len(c.worse) for c in cmps),
                "progress": sum(c.kind == "progress" for c in checks),
                "regress": sum(c.kind == "regress" for c in checks),
                "acceptance_ended": sum(c.kind == "acceptance-ended" for c in checks)}


# --- writing ---------------------------------------------------------------------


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


# --- what the run shows ---------------------------------------------------------------


class FleetConsole:
    """What a fleet run shows while it runs, on one stream (stdout): per target, the
    steps of its scan, and a verdict per system. With quiet, one line per target
    tested and the verdicts only. Systems that run in parallel prefix their lines
    with their name and show no live line, so that lines never mix."""

    def __init__(self, stream, *, quiet: bool = False, colour: bool = False):
        self.stream, self.quiet, self.colour = stream, quiet, colour
        self.lock = threading.Lock()
        self.parallel = False

    def say(self, text: str) -> None:
        if not self.quiet:
            with self.lock:
                self.stream.write(text + "\n")
                self.stream.flush()

    def system(self, s: System) -> SystemConsole:
        return SystemConsole(self, s)


class SystemConsole:
    """One system's part of the fleet console (FleetConsole.system)."""

    def __init__(self, fleet: FleetConsole | None, s: System):
        self.name = s.name
        if fleet is None:  # nothing shown
            self.progress = Progress(io.StringIO(), quiet=True)
            self.named = True
            return
        # The name goes before every line when systems run in parallel, or with quiet
        self.named = fleet.parallel or fleet.quiet
        live = fleet.stream.isatty() and not fleet.parallel
        self.progress = Progress(fleet.stream, live=live, quiet=fleet.quiet, colour=fleet.colour,
                                 prefix=f"{s.name}: " if self.named else "", lock=fleet.lock)

    def _say(self, text: str, *, quiet_too: bool = True) -> None:
        self.progress.say(text if self.named else f"{self.name}: {text}", quiet_too=quiet_too)

    def target(self, i: int, n: int, label: str) -> None:
        if self.progress.quiet:
            self.progress.say(f"testing {label}", quiet_too=True)
        elif self.named:
            self.progress.say(f"[{i}/{n}] {label}")
        else:
            self.progress.say(f"{self.name} [{i}/{n}] {label}")

    def failed(self, label: str, error: str) -> None:
        self._say(f"{label}: {error}")

    def verdict(self, verdict: str, seconds: float) -> None:
        self._say(f"{verdict} in {elapsed(seconds)}")


# --- one system --------------------------------------------------------------------


def run_system(s: System, kb: ProdKB, inv: Inventory, run_dir: Path,
               runs: list[Path], console: FleetConsole | None = None) -> SystemRun:
    shown = SystemConsole(console, s)
    began = time.monotonic()
    with shown.progress:
        out = _run_system(s, kb, inv, run_dir, runs, shown)
    shown.verdict(out.verdict, time.monotonic() - began)
    return out


def _settings(s: System, inv: Inventory, tr: TargetRun) -> list:
    """One target's settings for its reports, each with where in the inventory it
    came from."""
    t = tr.target
    compare = (tr.baseline or "none: no earlier report") if inv.compare == "previous" else "none"
    values = {"product": s.product_arg(t), "tests": s.tests, "outside": s.outside,
              "port_offset": s.port_offset, "try_default_credentials": s.try_credentials,
              "config": s.config, "attest": s.attest, "deployment": s.deployment,
              "compare": compare, "sni": t.sni, "cafile": s.cafile, "timeout": s.timeout,
              "workers": s.workers}

    def source(name: str) -> str:
        if name == "sni":
            return INV_TARGET if t.sni is not None else FROM_DEFAULT
        if name == "compare":
            return inv.compare_from
        return s.source(name)
    ext = tr.result.extensions.get(NAME)
    return prod_settings(values, source, ext.prod if ext is not None else None)


def _target_label(t: InvTarget) -> str:
    return str(t.target) + (f" ({t.component})" if t.component else "")


def _run_system(s: System, kb: ProdKB, inv: Inventory, run_dir: Path, runs: list[Path],
                shown: SystemConsole) -> SystemRun:
    progress = shown.progress
    out = SystemRun(s)
    opts = ProbeOptions(outside=s.outside, port_offset=s.port_offset,
                        offset_from="the inventory", try_credentials=s.try_credentials)
    evidence = []
    config_attached = False
    probed: set[str] = set()   # the hosts whose probes ran
    for i, t in enumerate(s.targets, 1):
        tr = TargetRun(t)
        out.targets.append(tr)
        shown.target(i, len(s.targets), _target_label(t))
        try:
            progress("connecting")
            scanner = Scanner(t.target.host, t.target.port, sni=t.sni, timeout=s.timeout,
                              workers=s.workers or DEFAULT_WORKERS, cafile=s.cafile,
                              scheme=t.target.scheme.name, user_agent=USER_AGENT,
                              progress=progress)
            # The configuration review goes with the first target that is reached, and
            # the probes with the first one reached on each host: planned with its first
            # target, they move to the next if that one cannot be reached
            host = t.target.host.lower()
            sections = sections_of(s, t) | ({PRODSETUP} if host not in probed else set())
            tr.result = run_scan(scanner, sections, s.prod, opts, timeout=s.timeout,
                                 workers=s.workers, progress=progress,
                                 with_config=not config_attached)
            if PRODSETUP in tr.result.sections:
                probed.add(host)
            progress.done()
        except ScanError as e:
            progress.abandon()
            tr.error = str(e)
            shown.failed(_target_label(t), str(e))
            continue
        ext = tr.result.extensions.get(NAME)
        config_attached = config_attached or (ext is not None and ext.config is not None)
        tr.findings = evaluate(tr.result)
        if s.product is not None:
            tr.selection = kb.select(s.product_arg(t), t.target.port)
            annotate(tr.findings, kb.tls, tr.selection)
        if s.prod is not None:
            s.prod.accept(tr.findings)
            # Each target under its own URL: its report calls only its own "this scan"
            evidence.append(s.prod.evidence_of(tr.result, tr.findings, tr.selection,
                                               label=str(t.target)))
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
        tr.result.options = _settings(s, inv, tr)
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
              parallel: int | None = None, console: FleetConsole | None = None,
              now: datetime | None = None) -> FleetRun:
    started = now or datetime.now(UTC)
    run_dir = inv.run_dir(started)
    run_dir.mkdir(parents=True, exist_ok=False)  # never write into an earlier run
    runs = previous_runs(inv, run_dir.name)
    fleet = FleetRun(inv, run_dir, started)
    workers = max(1, parallel or inv.parallel)
    if console is not None:
        console.parallel = workers > 1 and len(systems) > 1
        n = sum(len(s.targets) for s in systems)
        console.say(f"prodscan fleet run {run_dir.name}: {len(systems)} system"
                    f"{'s' if len(systems) != 1 else ''}, {n} target{'s' if n != 1 else ''}, "
                    f"reports in {run_dir}")

    def one(s: System) -> SystemRun:
        try:
            return run_system(s, kb, inv, run_dir, runs, console)
        except Exception as e:  # noqa: BLE001 - one system's bug must not stop the others
            failed = SystemRun(s)
            failed.errors.append(f"internal error: {type(e).__name__}: {e}")
            return failed

    with ThreadPoolExecutor(workers) as pool:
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
            "to_do": [c.check.id for c in comp.with_status(TO_DO)],
            "accepted_risk": [c.check.id for c in comp.with_status(RISK_ACCEPTED)]}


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


def _count(comp: Completion | None, key: str) -> str:
    """One count of the completion's total ('measured', or a status)."""
    return str(comp.summary()["total"][key]) if comp is not None else "-"


def _changes_text(ch: dict | None) -> str:
    if ch is None:
        return "no earlier run"
    parts = [f"{ch['fixed']} fixed", f"{ch['worse']} worse"]
    if ch["progress"] or ch["regress"]:
        parts.append(f"checks +{ch['progress']} -{ch['regress']}")
    if ch.get("acceptance_ended"):
        parts.append(f"{ch['acceptance_ended']} acceptance(s) ended")
    return ", ".join(parts)


def render_table(fleet: FleetRun) -> str:
    rows = [(sr.system.name, sr.verdict, _done(sr.comp), _count(sr.comp, "measured"),
             _count(sr.comp, ATTESTED), _count(sr.comp, FAILED), _count(sr.comp, TO_DO),
             _count(sr.comp, RISK_ACCEPTED), _changes_text(sr.changes()))
            for sr in fleet.systems]
    head = ("system", "verdict", "done", "measured", "attested", "failed", "to do", "accepted",
            "since the previous run")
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
         "<table><tr><th>System</th><th>Verdict</th><th>Done</th><th>Measured</th>"
         "<th>Attested</th><th>Failed</th><th>To do</th><th>Accepted</th>"
         "<th>Since the previous run</th><th>Reports</th></tr>"]
    for sr in fleet.systems:
        links = " ".join(
            f"<a href='{e(rel, quote=True)}'>{e(t.target.component or str(t.target.target))}"
            f" ({e(fmt)})</a>" for t in sr.targets for fmt, rel in t.reports.items())
        notes = [f"{t.target.target}: {t.error}" for t in sr.targets if t.error] \
            + sr.errors + [f"warning: {w}" for w in sr.system.warnings]
        p.append(f"<tr><td><b>{e(sr.system.name)}</b><br><small>{e(sr.system.product or '')}"
                 f"</small></td><td>{html_tag(colour[sr.verdict], sr.verdict)}</td>"
                 f"<td>{e(_done(sr.comp))}</td>"
                 + "".join(f"<td>{_count(sr.comp, k)}</td>" for k in (
                     "measured", ATTESTED, FAILED, TO_DO, RISK_ACCEPTED)) +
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
                           f"{prober_of(s, t).target} (or with this target if that one "
                           "cannot be reached)")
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
