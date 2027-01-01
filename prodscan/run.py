"""What a single scan and a fleet run (prodscan --inventory) share: reading the
production-setup inputs (the product's checklist, the attestations, the copy of
deployment.toml, earlier reports) before anything is sent, scanning one target
with the production-setup probes, and the exit code of a result."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime

from tlsscan.cli import scan_settings, setting, tests_text
from tlsscan.compare import CompareError, load_baseline
from tlsscan.findings import Finding, Severity, not_applicable, unknowns, verdict
from tlsscan.kb import Selection
from tlsscan.scanner import SECTIONS, RunOption, Scanner, ScanResult

from .completion import (
    THIS_SCAN,
    AttestationError,
    Completion,
    Evidence,
    EvidenceError,
    completion,
    evidence_from_report,
    evidence_from_scan,
    load_attestations,
)
from .configreview import ConfigReview, review
from .extension import attach
from .findings import CONFIG, NAME, OFFSET_FROM_CONFIG, PRODSETUP
from .kb import ProdCheck, ProdKB, ProdProfile, Product
from .prodsetup import ProdProber, ProdSetupResult, port_offset

EXIT_OK, EXIT_COULD, EXIT_MUST, EXIT_ERROR = 0, 1, 2, 3
DEPLOYMENTS = ("vm", "k8s")
# The sections every scan of a target runs, whatever TLS tests are picked: the
# probes, and the certificate checks the default-keystore check relies on
ALWAYS_SECTIONS = {PRODSETUP, "certs"}

DEFAULT_TIMEOUT, DEFAULT_WORKERS = 5.0, 4
# Where a fleet run's settings came from, as the reports say it
INV_SYSTEM, INV_TARGET, INV_DEFAULTS = ("inventory: the system's table",
                                        "inventory: the target", "inventory: [defaults]")

ProgressFn = Callable[[str], None]


class RunError(Exception):
    """An input of the run cannot be used. Raised before anything is sent."""


@dataclass
class ProbeOptions:
    """What the production-setup probes are told."""
    outside: bool = False
    port_offset: int | None = None
    offset_from: str = "--port-offset"   # where port_offset came from
    try_credentials: bool = False


@dataclass
class ProdSetup:
    """The production-setup part of a run, read and checked before anything is
    sent over the network."""
    product: Product
    profile: ProdProfile
    checks: list[ProdCheck]
    attestations: object = None           # completion.Attestations
    config: ConfigReview | None = None
    reports: list[tuple[str, dict]] = field(default_factory=list)  # --with: (path, data)
    evidence: list[Evidence] = field(default_factory=list)         # from the reports
    deployment: str | None = None         # vm | k8s: the commands the to-do list shows

    def load_reports(self, host: str | None) -> None:
        """Check the earlier reports against the host (None: the first report's)."""
        self.evidence = []
        for path, data in self.reports:
            host = host or (data.get("target") or {}).get("host")
            try:
                self.evidence.append(evidence_from_report(data, path, host, self.product.id))
            except EvidenceError as e:
                raise RunError(f"--with: {e}") from e

    def offset(self, opts: ProbeOptions) -> tuple[int | None, str]:
        """The port offset for the probes, and where it comes from: the options (the
        inventory or --port-offset), else the copy of deployment.toml; None: work it
        out from the scanned port."""
        if opts.port_offset is not None:
            return opts.port_offset, opts.offset_from
        if self.config is not None and self.config.offset is not None:
            return self.config.offset, OFFSET_FROM_CONFIG
        return None, ""

    def add_to(self, result: ScanResult, scanner: Scanner, sections: set[str],
               opts: ProbeOptions, *, timeout: float, workers: int | None,
               progress: ProgressFn | None = None, with_config: bool = True) -> None:
        """Add the configuration review and the network probes to a scan's result."""
        ext = attach(result)
        if with_config and self.config is not None:
            ext.config = self.config
            result.sections.add(CONFIG)
        if PRODSETUP in sections:
            offset, offset_from = self.offset(opts)
            # The prober's requests always say prodscan (its default User-Agent)
            prober = ProdProber(scanner.host, scanner.ip, scanner.port, sni=scanner.sni,
                                timeout=timeout, workers=workers, progress=progress)
            ext.prod = prober.run(self.profile, offset=offset, offset_from=offset_from,
                                     outside=opts.outside, try_credentials=opts.try_credentials)
            result.sections.add(PRODSETUP)
            result.finished = datetime.now(UTC)

    def accept(self, findings: list[Finding]) -> None:
        """Mark the findings that the attestation file accepts as risks: they no longer
        count toward the exit code. Call it before evidence_of and the reports."""
        if self.attestations is not None:
            self.attestations.accept(findings)

    def evidence_of(self, result: ScanResult, findings: list[Finding],
                    selection: Selection | None, label: str = THIS_SCAN) -> Evidence:
        """The scan's findings for the completion, under `label`, which its report
        calls "this scan" (a fleet system's targets share one completion)."""
        component = (selection.components[0].id
                     if selection is not None and len(selection.components) == 1 else None)
        ext = result.extensions.get(NAME)
        prod = ext.prod if ext is not None else None
        outside = prod.outside if prod is not None else ext is not None and ext.outside
        attach(result).this_scan = label
        return evidence_from_scan(findings, component, result.sections, outside=outside,
                                  label=label, not_applicable=not_applicable(result))

    def complete(self, evidence: Iterable[Evidence],
                 results: Iterable[ScanResult] = ()) -> Completion:
        """The completion report from these scans, plus the earlier reports. The
        reports of `results` show it."""
        comp = completion(self.product, self.checks, self.profile.guidelines,
                          [*evidence, *self.evidence], self.attestations)
        comp.deployment = self.deployment
        for r in results:
            attach(r).completion = comp
        return comp


def load_prod_setup(kb: ProdKB, product: str, *, config: str | None = None,
                    attest: str | None = None, with_reports: Iterable[str] = (),
                    deployment: str | None = None, max_age_days: int | None = None,
                    today: date | None = None) -> ProdSetup:
    """Read and check everything the production-setup inputs name. RunError says
    what is unusable; nothing has been sent then."""
    pid = product.partition(":")[0]
    p = kb.products.get(pid)
    profile = kb.prod_profile(pid) if p is not None else None
    checks = kb.prod_checks(pid) if p is not None else []
    if p is None or p.kind != "product" or profile is None or not checks:
        raise RunError(f"--product {pid}: no production-setup checklist for this product "
                       f"(products that have one: {', '.join(kb.checklist_products())})")
    prod = ProdSetup(p, profile, checks, deployment=deployment)
    if attest:
        try:
            prod.attestations = load_attestations(attest, checks, pid, today=today,
                                                  max_age_days=max_age_days)
        except AttestationError as e:
            raise RunError(f"--attest: {e}") from e
    for path in with_reports:
        try:
            prod.reports.append((path, load_baseline(path)))
        except CompareError as e:
            raise RunError(f"--with: {e}") from e
    if config:
        if profile.config_rules is None:
            raise RunError(f"--config: no deployment.toml review for {pid}")
        prod.config = review(config, profile.config_rules)
        if prod.config.error:
            raise RunError(f"--config: {config}: {prod.config.error}")
        age = config_age_days(prod.config, today)
        if max_age_days is not None and age is not None and age > max_age_days:
            prod.config.notes.insert(0, f"this copy of deployment.toml is {age} days old "
                                        f"(more than {max_age_days}): copy it again from "
                                        "the server")
    return prod


def prod_settings(values: dict, source: Callable[[str], str],
                  probes: ProdSetupResult | None = None, *, scanned: bool = True
                  ) -> list[RunOption]:
    """The run's settings as the reports show them, from `values` by name (product,
    tests, outside, port_offset, try_default_credentials, config, attest, with,
    deployment, compare, then tlsscan's sni, cafile, timeout and workers); `source(name)`
    says where each came from. A port offset not given is the one the probes worked
    out. An offline review (not `scanned`) has no scan settings."""
    def yes(name: str) -> RunOption:
        return setting(name, "yes" if values.get(name) else "no", source(name))
    out = [setting("product", values["product"], source("product"))]
    if scanned:  # the tests picked: the certificate checks and the probes always run
        out += [setting("tests", tests_text(values.get("tests")), source("tests")),
                yes("outside")]
        if values.get("port_offset") is not None:
            out.append(setting("port_offset", values["port_offset"], source("port_offset")))
        elif probes is not None:
            out.append(setting("port_offset", probes.offset,
                               probes.offset_from if probes.offset_from.startswith("assumed")
                               else f"worked out from {probes.offset_from}"))
        out.append(yes("try_default_credentials"))
    out += [setting(name, values.get(name) or "none", source(name))
            for name in ("config", "attest")]
    out += [setting("with", ", ".join(values.get("with") or ()) or "none", source("with")),
            setting("deployment", values.get("deployment") or "vm and k8s",
                    source("deployment")),
            setting("compare", values.get("compare") or "none", source("compare"))]
    if scanned:
        workers = values.get("workers") or (f"{DEFAULT_WORKERS} for the TLS tests, one per "
                                            "internal port for the probes")
        out += [o for o in scan_settings({**values, "workers": workers}, source)
                if o.name != "tests"]
    return out


def config_age_days(config: ConfigReview, today: date | None = None) -> int | None:
    if config.modified is None:
        return None
    return ((today or datetime.now(UTC).date()) - config.modified.date()).days


def scan(scanner: Scanner, sections: set[str], prod: ProdSetup | None = None,
         opts: ProbeOptions | None = None, *, timeout: float, workers: int | None,
         progress: ProgressFn | None = None, with_config: bool = True) -> ScanResult:
    """Scan one target: the TLS sections, then the production-setup probes and the
    configuration review. Raises ScanError."""
    result = scanner.scan(sorted(sections & set(SECTIONS)))
    if prod is not None:
        prod.add_to(result, scanner, sections, opts or ProbeOptions(), timeout=timeout,
                    workers=workers, progress=progress, with_config=with_config)
    return result


def offline_result(host: str = "") -> ScanResult:
    """The result of a run with no scan: a configuration review, attestations and
    earlier reports only. tlsscan reports it as an "offline review"."""
    now = datetime.now(UTC)
    return ScanResult(host=host, port=0, ip="", sni=None, sections=set(), started=now,
                      finished=now, scheme="")


def outcome(result: ScanResult, findings: list[Finding]) -> int:
    """The exit code: the verdict (0, 1, 2), or 3 when nothing could be concluded."""
    if result.scheme and not any(result.protocols.values()):
        return EXIT_ERROR
    if not findings and (unknowns(result) or not result.scheme):
        return EXIT_ERROR
    return {Severity.OK: EXIT_OK, Severity.COULD: EXIT_COULD,
            Severity.MUST: EXIT_MUST}[verdict(findings)]


def expected_offset(prod: ProdSetup, opts: ProbeOptions, port: int) -> tuple[int | None, str]:
    """The offset the probes will use, as the dry run reports it (None: the scanned
    port tells nothing, so the probes assume 0)."""
    offset, source = prod.offset(opts)
    if offset is not None:
        return offset, source
    return port_offset(port, prod.profile), "the scanned port"
