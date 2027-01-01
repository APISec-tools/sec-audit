"""Command line entry point of prodscan."""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from dataclasses import replace
from datetime import UTC, date, datetime

from tlsscan import __version__ as tlsscan_version
from tlsscan.cli import (
    RECOMPUTE_DEFAULT,
    RECOMPUTE_GIVEN,
    SCAN_OPTIONS,
    TESTS,
    Parser,
    check_cafile,
    command_line_source,
    options_given,
    recompute_settings,
    setting,
    parse_tests,
    sections_for,
    write_standalone_page,
)
from tlsscan.compare import CompareError, compare, load_baseline
from tlsscan.findings import FINDING_IDS, evaluate
from tlsscan.kb import KBError, annotate
from tlsscan.output import (
    DEFAULT,
    OutputError,
    console,
    default_stem,
    finish,
    plan_reports,
    use_colour,
    write_reports,
)
from tlsscan.progress import Progress
from tlsscan.recompute import RecomputeError, load_report, product_of
from tlsscan.text import clean_server_text
from tlsscan.report import render_html, render_summary, to_json
from tlsscan.scanner import SECTIONS, ScanError, Scanner
from tlsscan.target import TargetError, host_name_error, parse_target

from . import __version__
from .attestview import render_attestations_html
from .completion import attestation_template
from .extension import attach
from .findings import CONFIG, NAME, PROD_FINDING_IDS
from .run import DEFAULT_WORKERS
from .kb import ProdKB
from .kbview import render_prod_kb_html
from .prodsetup import USER_AGENT
from .run import (
    ALWAYS_SECTIONS,
    DEPLOYMENTS,
    EXIT_COULD,
    EXIT_ERROR,
    EXIT_MUST,
    EXIT_OK,
    ProbeOptions,
    ProdSetup,
    RunError,
    load_prod_setup,
    offline_result,
    outcome,
    prod_settings,
)
from .run import scan as run_scan

__all__ = ["EXIT_COULD", "EXIT_ERROR", "EXIT_MUST", "EXIT_OK", "main"]

PROG = "prodscan"

EXAMPLES = (
    "https://apim.example.com:9443 --product wso2-apim --config deployment.toml",
    "https://apim.example.com:8243 --product wso2-apim:gateway --json gateway.json",
    "https://apim.example.com:9443 --product wso2-apim --with gateway.json --attest answers.toml",
    "https://is.example.com:9443 --product wso2-is --outside",
    "--product wso2-is --config deployment.toml --attest answers.toml",
    "--product wso2-apim --attest-template > answers.toml",
    "--inventory fleet.toml --dry-run",
)


def _epilog() -> str:
    return "\n".join([
        "With a target, prodscan probes the product's ports and paths (TCP connects, one",
        "TLS handshake per TLS port, unauthenticated GETs of fixed paths) and runs",
        "tlsscan's TLS tests (--tests, default all; the certificate checks always run).",
        "Without one, it reviews a copy of deployment.toml and sends nothing.",
        "",
        "The reports go to files: prodscan-HOST-PORT-TIME.html and .json in the current",
        "directory, or only the one --html or --json names. stdout shows the progress",
        "(-q: none), then a summary.",
        "",
        "examples:",
        *(f"  {PROG} {e}" for e in EXAMPLES),
        "",
        "exit codes: 0 all green, 1 some orange, 2 some red, 3 no verdict (usage error,",
        "scan failure, or nothing measured). Checks to do or attested, and findings",
        "accepted as risks in the --attest file, do not change it.",
        "",
        "Only scan servers you own or are authorised to test.",
    ])


def build_parser() -> argparse.ArgumentParser:
    ap = Parser(
        prog=PROG,
        description="Report how far a WSO2 deployment is from the vendor's production\n"
                    "security guidelines, without running anything on the server: network\n"
                    "probes, tlsscan's TLS tests, a review of a copy of its configuration,\n"
                    "and your answers for what no tool can see.",
        epilog=_epilog(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("target", nargs="?",
                    help="https://host[:port] of the product, e.g. https://apim.example.com:9443")
    ap.add_argument("--version", action="version",
                    version=f"{PROG} {__version__} (tlsscan {tlsscan_version})")

    prod = ap.add_argument_group("product")
    prod.add_argument("--product", metavar="ID[:COMPONENT]",
                      help="the product deployed, e.g. wso2-apim or wso2-apim:gateway "
                           "(see --list-products)")
    prod.add_argument("--config", metavar="FILE",
                      help="review a copy of the product's deployment.toml (copy it off the "
                           "server first); reports key paths, never values. Works without a "
                           "target")
    prod.add_argument("--attest", metavar="FILE",
                      help="your answers for the checks prodscan cannot measure, and the "
                           "risks you accept, with a reason and an expiry date "
                           "(start from --attest-template)")
    prod.add_argument("--attest-template", action="store_true",
                      help="print a ready-to-fill attestation file for --product and exit")
    prod.add_argument("--attest-html", metavar="FILE",
                      help="write the --attest file as a readable HTML page (the accepted "
                           "risks and their terms, the answers, the checks still open) to "
                           "FILE ('-': stdout) and exit; nothing is sent")
    prod.add_argument("--with", dest="with_reports", metavar="REPORT", action="append",
                      default=[],
                      help="an earlier --json report of another component of the same host "
                           "(the API gateway, say), counted in the completion report "
                           "(repeatable)")
    prod.add_argument("--deployment", choices=DEPLOYMENTS,
                      help="show only the VM or only the Kubernetes commands in the to-do "
                           "list (default: both)")

    probes = ap.add_argument_group("probes (with a target)")
    probes.add_argument("--outside", action="store_true",
                        help="this scan runs from outside the DMZ: also check that admin "
                             "paths and internal ports are blocked (TCP connects only)")
    probes.add_argument("--port-offset", type=int, metavar="N",
                        help="the product's port offset (default: from --config, else worked "
                             "out from the target port)")
    probes.add_argument("--try-default-credentials", action="store_true",
                        help="send ONE request with the product's published default admin "
                             "credentials; never retried, but a failed attempt may count "
                             "towards locking the account")

    scan = ap.add_argument_group("TLS tests (with a target; see tlsscan --help)")
    scan.add_argument("--tests", type=parse_tests, metavar="LIST",
                      help=f"comma-separated TLS tests: {', '.join(TESTS)} (default: all). "
                           "The certificate checks and the probes always run")
    scan.add_argument("-p", "--port", type=int, help="port (default: 443)")
    scan.add_argument("--sni", help="server name to send (default: the host; '' to send none)")
    scan.add_argument("--cafile", metavar="FILE",
                      help="verify the certificate chain against this PEM CA bundle instead "
                           "of the system CA store (for internal CAs)")
    scan.add_argument("--timeout", type=float, default=5.0,
                      help="seconds per connection (default 5)")
    scan.add_argument("--workers", type=int, default=None,
                      help="parallel connections (default 4 for the TLS tests, and one per "
                           "internal port for those probes; set it to limit both, for "
                           "fragile servers)")

    out = ap.add_argument_group("output (the reports always go to files, both of them unless "
                                "one is named; stdout shows the progress, then a summary)")
    out.add_argument("--html", metavar="FILE", nargs="?", const=DEFAULT,
                     help="write only the HTML report, to FILE (default name: "
                          "prodscan-HOST-PORT-TIME.html). '-' writes it to stdout")
    out.add_argument("--json", metavar="FILE", nargs="?", const=DEFAULT,
                     help="write only the JSON report, to FILE (default name: "
                          "prodscan-HOST-PORT-TIME.json), for --compare and --with. '-' "
                          "writes it to stdout; the progress and the summary then go to stderr")
    out.add_argument("--compare", metavar="BASELINE",
                     help="compare with an earlier --json report of the same target: "
                          "findings fixed or worse, checks whose status changed")
    out.add_argument("--from", dest="recompute", metavar="REPORT",
                     help="recompute an earlier --json report instead of testing: its "
                          "findings as measured then, with the --attest file, --with "
                          "reports and the knowledge base applied again; nothing is sent, "
                          "and the reports say so")
    out.add_argument("--no-color", action="store_true", help="plain text output")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="no progress: only the summary and the report paths (in a fleet "
                          "run, one line per target tested and the table)")

    kb = ap.add_argument_group("knowledge base")
    kb.add_argument("--list-products", action="store_true",
                    help="list the products that have a production checklist, and exit")
    kb.add_argument("--kb", metavar="DIR", action="append", default=[],
                    help="extra prodscan knowledge-base directory (repeatable; also "
                         "$PRODSCAN_KB). Later directories override earlier ones by id")
    kb.add_argument("--tls-kb", metavar="DIR", action="append", default=[],
                    help="extra tlsscan knowledge-base directory, for the TLS fixes "
                         "(repeatable; also $TLSSCAN_KB)")
    kb.add_argument("--check-kb", action="store_true",
                    help="validate the knowledge-base files and exit (1 on errors)")
    kb.add_argument("--kb-html", metavar="FILE",
                    help="write the production checklists as a readable HTML catalogue "
                         "(every check, what measures it, what the probes contact, every "
                         "fix) to FILE ('-': stdout) and exit")

    fleet = ap.add_argument_group(
        "fleet (several systems from one inventory file)",
        "Audit every system an inventory describes, each run in its own directory, with a "
        "summary and a comparison with the previous run. Everything is checked before "
        "anything is sent.")
    fleet.add_argument("--inventory", metavar="FILE",
                       help="the inventory (TOML; start from --inventory-template)")
    fleet.add_argument("--inventory-template", action="store_true",
                       help="print a commented inventory to start from, and exit")
    fleet.add_argument("--dry-run", action="store_true",
                       help="check the inventory and list everything a run would read, "
                            "contact and write, without sending anything")
    fleet.add_argument("--select", metavar="NAMES",
                       help="only these systems (comma-separated names)")
    fleet.add_argument("--tag", metavar="TAGS",
                       help="only the systems that have all these tags (comma-separated)")
    fleet.add_argument("--parallel", type=int, metavar="N",
                       help="systems scanned at the same time (default: the inventory's "
                            "'parallel', else 1)")
    return ap


def list_products(kb: ProdKB) -> int:
    for p in sorted(kb.products.values(), key=lambda p: (p.kind != "product", p.id)):
        if p.kind == "stack":
            print(f"{p.id}  (shared checks)")
            print(f"    {p.name}")
        else:
            print(p.id)
            versions = p.tls.versions if p.tls is not None else ""
            print(f"    {p.name}" + (f", {versions}" if versions else ""))
            for c in p.components:
                ports = ", ".join(map(str, c.ports)) or "any port"
                print(f"    component {p.id}:{c.id}  ports {ports}  {c.name}")
        if p.extends:
            print(f"    extends {', '.join(p.extends)}")
        checks = f"{len(kb.prod_checks(p.id))} checks, " if p.kind == "product" else ""
        print(f"    {checks}{len(p.fixes)} fixes, reviewed {p.reviewed or 'n/a'}, "
              f"file {p.path}")
        for old in p.overrides:
            print(f"    overrides {old}")
    for e in [*kb.errors, *kb.tls.errors]:
        print(f"warning: {e}", file=sys.stderr)
    return 0


def check_kb(kb: ProdKB) -> int:
    print("Knowledge-base directories, in load order:")
    for d in kb.dirs:
        print(f"  {'✓' if d.is_dir() else '·'} {d}")
    print("tlsscan's, for the products and their TLS fixes:")
    for d in kb.tls.dirs:
        print(f"  {'✓' if d.is_dir() else '·'} {d}")
    print()
    for p in sorted(kb.products.values(), key=lambda p: p.id):
        if p.kind == "stack":
            print(f"  {p.id:<30} {len(p.prod_checks)} shared checks")
            continue
        gaps = sorted(kb.prod_coverage_gaps(p.id))
        status = f"{len(kb.prod_checks(p.id))} checks, {len(p.fixes)} fixes"
        if gaps:
            status += f"; no fix yet for: {', '.join(gaps)}"
        print(f"  {p.id:<30} {status}")
    errors = [*kb.errors, *(f"tlsscan: {e}" for e in kb.tls.errors)]
    if errors:
        print(f"\n{len(errors)} error(s):")
        for e in errors:
            print(f"  {e}")
        return 1
    print("\nNo errors.")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run prodscan. Exit codes 0, 1 and 2 are verdicts, so every failure exits 3.

    An uncaught exception would make Python exit 1, which reads as "orange".
    """
    try:
        return _main(argv)
    except KeyboardInterrupt:
        print(f"\n{PROG}: interrupted", file=sys.stderr)
        return 130
    except Exception:  # noqa: BLE001 - any bug must not look like a verdict
        traceback.print_exc()
        print(f"{PROG}: internal error; no verdict (exit 3)", file=sys.stderr)
        return EXIT_ERROR


def _fail(message: str) -> int:
    print(f"{PROG}: {message}", file=sys.stderr)
    return EXIT_ERROR


def _load_kb(args) -> ProdKB | None:
    """The knowledge base, or None (errors printed) when it has errors."""
    kb = ProdKB.load(args.kb, tls_dirs=args.tls_kb)
    errors = [*kb.errors, *(f"tlsscan: {e}" for e in kb.tls.errors)]
    if errors:
        for e in errors:
            print(f"{PROG}: knowledge base: {e}", file=sys.stderr)
        print(f"{PROG}: fix these, or check them with --check-kb", file=sys.stderr)
        return None
    return kb


def _main(argv: list[str] | None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    if not argv:
        # Nothing asked: show the help rather than an error. Still exit 3, not 0, so
        # that a CI job with its variables unset does not pass as green.
        parser.print_help()
        return EXIT_ERROR
    args = parser.parse_args(argv)
    if args.inventory_template:
        from .inventory import TEMPLATE
        print(TEMPLATE, end="")
        return EXIT_OK
    if args.inventory or args.dry_run or args.select or args.tag or args.parallel is not None:
        return _fleet(parser, args)
    if args.check_kb:
        return check_kb(ProdKB.load(args.kb, tls_dirs=args.tls_kb))
    if args.kb_html:
        kb = _load_kb(args)
        if kb is None:
            return EXIT_ERROR
        return write_standalone_page(args.kb_html, render_prod_kb_html(kb), PROG)
    if args.list_products:
        return list_products(ProdKB.load(args.kb, tls_dirs=args.tls_kb))
    if args.recompute:
        return _recompute(parser, args)
    if not args.product:
        parser.error("--product is required, e.g. --product wso2-apim (see --list-products)")
    if not args.target:
        scan_options = [o for o, on in (
            ("--outside", args.outside), ("--port-offset", args.port_offset is not None),
            ("--try-default-credentials", args.try_default_credentials),
            ("--tests", args.tests is not None), ("--port", args.port is not None),
            ("--sni", args.sni is not None), ("--cafile", args.cafile is not None)) if on]
        if scan_options and not args.attest_template:
            parser.error(f"{', '.join(scan_options)}: only with a target")
    if args.attest_html is not None:
        if not args.attest:
            parser.error("--attest-html: give the file to show with --attest FILE")
        if args.target:
            parser.error("--attest-html only reads the --attest file: give no target")
    if args.port_offset is not None and not 0 <= args.port_offset < 65535:
        parser.error("--port-offset: must be between 0 and 65534")
    started = datetime.now(UTC)
    kb = _load_kb(args)
    if kb is None:
        return EXIT_ERROR
    try:
        if args.attest_template:
            prod = load_prod_setup(kb, args.product)
            print(attestation_template(prod.product, prod.checks, date.today()), end="")
            return EXIT_OK
        if args.attest_html is not None:
            prod = load_prod_setup(kb, args.product, attest=args.attest)
            return write_standalone_page(args.attest_html, render_attestations_html(
                prod.product, prod.checks, prod.attestations), PROG)
        prod = load_prod_setup(kb, args.product, config=args.config, attest=args.attest,
                               with_reports=args.with_reports, deployment=args.deployment)
    except RunError as e:
        return _fail(str(e))
    if not args.target:
        if not (args.config or args.with_reports or args.attest):
            parser.error("give a target to scan, or --config, --with or --attest for an "
                         "offline review (see --help)")
        return _offline(args, kb, prod, started, _source(parser, args))
    if not any(c in args.target for c in ":/."):
        # A bare word: an option typed without its dashes ("list-products", "help")?
        hint = parser.option_hint(args.target)
        if hint:
            parser.error(f"{args.target!r} is not a target (a target looks like "
                         f"https://apim.example.com:9443); did you mean {hint}?")
    try:
        target = parse_target(args.target, args.port)
    except TargetError as e:
        return _fail(str(e))
    if not target.scheme.http:
        return _fail(f"{target.scheme.name}:// does not carry HTTP; scan the product's "
                     "https:// port")
    host, port = target.host, target.port
    sections = (sections_for(args.tests) if args.tests else set(SECTIONS)) | ALWAYS_SECTIONS

    if args.sni:
        problem = host_name_error(args.sni)
        if problem:
            return _fail(f"--sni: {problem}")
    if args.cafile is not None:
        problem = check_cafile(args.cafile)
        if problem:
            return _fail(f"--cafile: {problem}")
    baseline = None
    if args.compare:
        try:
            baseline = load_baseline(args.compare)
        except CompareError as e:
            return _fail(f"--compare: {e}")
    try:
        selection = kb.select(args.product, port)
        prod.load_reports(host)
        reports = plan_reports(args.html, args.json,
                               default_stem(PROG, f"{host}-{port}", started))
    except (KBError, RunError) as e:
        return _fail(str(e))
    except OutputError as e:
        return _fail(str(e))

    out = console(reports)
    colour = _colour(args, out)
    progress = Progress(out, live=out.isatty(), quiet=args.quiet, colour=colour)
    progress.say(f"{PROG}: {_product(selection)} at {target}")
    read = _read_line(args, prod)
    if read:
        progress.say(f"  {read}")
    try:
        with progress:
            progress("connecting")
            scanner = Scanner(host, port, sni=args.sni, timeout=args.timeout,
                              workers=args.workers or DEFAULT_WORKERS, progress=progress,
                              cafile=args.cafile, scheme=target.scheme.name,
                              user_agent=USER_AGENT)
            opts = ProbeOptions(outside=args.outside, port_offset=args.port_offset,
                                try_credentials=args.try_default_credentials)
            result = run_scan(scanner, sections, prod, opts, timeout=args.timeout,
                              workers=args.workers, progress=progress)
    except ScanError as e:
        return _fail(str(e))

    ext = result.extensions.get(NAME)
    result.options = prod_settings(_values(args), _source(parser, args),
                                   ext.prod if ext is not None else None)
    findings = evaluate(result)
    annotate(findings, kb.tls, selection)
    prod.accept(findings)
    prod.complete([prod.evidence_of(result, findings, selection)], [result])
    code = _output(args, reports, out, colour, result, findings, selection, baseline, started)
    return code if code is not None else outcome(result, findings)


def _values(args) -> dict:
    """The settings of a run, by name, for prod_settings."""
    return {**vars(args), "with": args.with_reports}


def _source(parser: argparse.ArgumentParser, args):
    return command_line_source(parser, args, {"with": "with_reports"})


def _colour(args, stream) -> bool:
    return use_colour(args.no_color, stream)


def _product(selection) -> str:
    """"WSO2 API Manager (gateway)": the product, and the component when one is named."""
    comps = selection.components
    return selection.product.name + (f" ({comps[0].id})" if len(comps) == 1 else "")


def _read_line(args, prod: ProdSetup) -> str:
    """What the run read, for the progress: file names, dates and counts, never content."""
    parts = []
    if prod.config is not None:
        when = f", modified {prod.config.modified:%Y-%m-%d}" if prod.config.modified else ""
        parts.append(f"{args.config} (configuration copy{when})")
    a = prod.attestations
    if a is not None:
        n, m = len(a.entries), len(a.findings)
        parts.append(f"{args.attest} ({n} check{'s' if n != 1 else ''} answered"
                     + (f", {m} finding{'s' if m != 1 else ''} accepted as risks" if m else "")
                     + ")")
    parts += [f"{path} (earlier report)" for path, _ in prod.reports]
    if args.compare:
        parts.append(f"{args.compare} (baseline)")
    return "read " + ", ".join(parts) if parts else ""


def _output(args, reports, out, colour, result, findings, selection, baseline,
            started) -> int | None:
    """Write the reports, then show the summary and where the reports are. EXIT_ERROR
    if a report cannot be written, else None."""
    cmp = compare(baseline, args.compare, result, findings) if baseline is not None else None
    try:
        written = write_reports(reports, {
            "json": lambda: json.dumps(to_json(result, findings, selection, cmp), indent=2),
            "html": lambda: render_html(result, findings, selection, cmp)})
    except OutputError as e:
        return _fail(str(e))
    finish(out, render_summary(result, findings, colour, selection, cmp), written,
           (datetime.now(UTC) - started).total_seconds(), quiet=args.quiet)
    return None


def _offline(args, kb: ProdKB, prod: ProdSetup, started: datetime, source) -> int:
    """No target: the configuration review, attestations and earlier reports only."""
    baseline = None
    if args.compare is not None:
        try:
            baseline = load_baseline(args.compare)
        except CompareError as e:
            return _fail(f"--compare: {e}")
    try:
        prod.load_reports(None)
        selection = replace(kb.select(args.product, 0), note="")
        reports = plan_reports(args.html, args.json,
                               default_stem(PROG, f"offline-{prod.product.id}", started))
    except (RunError, KBError, OutputError) as e:
        return _fail(str(e))
    out = console(reports)
    colour = _colour(args, out)
    progress = Progress(out, quiet=args.quiet, colour=colour)
    progress.say(f"{PROG}: {_product(selection)}, offline review (nothing is sent)")
    read = _read_line(args, prod)
    if read:
        progress.say(f"  {read}")
    result = offline_result(next(((d.get("target") or {}).get("host")
                                  for _, d in prod.reports), None) or "")
    ext = attach(result)
    if prod.config is not None:
        ext.config = prod.config
        result.sections.add(CONFIG)
    result.options = prod_settings(_values(args), source, scanned=False)
    findings = evaluate(result)
    annotate(findings, kb.tls, selection)
    prod.accept(findings)
    prod.complete([prod.evidence_of(result, findings, selection)], [result])
    code = _output(args, reports, out, colour, result, findings, selection, baseline, started)
    return code if code is not None else outcome(result, findings)


# What --from leaves out, besides tlsscan's scan options: what says how to probe or
# review, and the options that exit before any report
_NOT_WITH_FROM = (*SCAN_OPTIONS, "outside", "port_offset", "try_default_credentials",
                  "config", "compare", "attest_template", "attest_html")


def _recompute(parser: argparse.ArgumentParser, args) -> int:
    """--from: the earlier report's findings, with the attest file, the --with reports
    and the knowledge base applied again. Every input is read and checked; no socket
    is opened."""
    started = datetime.now(UTC)
    if args.target:
        parser.error("--from recomputes an earlier report: give no target")
    refused = options_given(parser, args, _NOT_WITH_FROM)
    if refused:
        parser.error(f"--from runs no test: {', '.join(refused)} cannot be used with it"
                     + (" (compare the earlier report itself)" if "--compare" in refused
                        else ""))
    kb = _load_kb(args)
    if kb is None:
        return EXIT_ERROR
    try:
        result = load_report(args.recompute, PROG, FINDING_IDS | PROD_FINDING_IDS)
    except RecomputeError as e:
        return _fail(f"--from: {e}")
    data = result.recomputed.data
    then = product_of(data)
    if then is None:
        return _fail(f"--from: {result.recomputed.path}: it names no product")
    if args.product and args.product.split(":")[0] != then.split(":")[0]:
        return _fail(f"--product {args.product}: the earlier report was scanned with "
                     f"--product {then}; leave --product out to use it")
    product = args.product or then
    try:
        prod = load_prod_setup(kb, product, attest=args.attest,
                               with_reports=args.with_reports, deployment=args.deployment)
        if result.scheme:
            selection = kb.select(product, result.port)
        else:  # an offline review
            selection = replace(kb.select(product, 0), note="")
        prod.load_reports(result.host or None)
        where = (f"{result.host}-{result.port}" if result.scheme
                 else f"offline-{prod.product.id}")
        reports = plan_reports(args.html, args.json,
                               default_stem(PROG, f"recomputed-{where}", started))
    except (RunError, KBError, OutputError) as e:
        return _fail(str(e))

    ext = attach(result)
    then_prod = data.get("prod_setup") if isinstance(data.get("prod_setup"), dict) else {}
    ext.outside = then_prod.get("outside") is True
    ext.earlier_notes = _earlier_notes(then_prod)

    def now(name: str, value) -> object:
        given = options_given(parser, args, [{"with": "with_reports"}.get(name, name)])
        return setting(name, value or "none", RECOMPUTE_GIVEN if given else RECOMPUTE_DEFAULT)
    result.options = recompute_settings(result.options, {
        "attest": now("attest", args.attest),
        "with": now("with", ", ".join(args.with_reports)),
        "deployment": now("deployment", args.deployment or "vm and k8s"),
        **({"product": now("product", args.product)} if args.product else {})})
    out = console(reports)
    colour = _colour(args, out)
    progress = Progress(out, quiet=args.quiet, colour=colour)
    progress.say(f"{PROG}: {_product(selection)}, recomputing {result.recomputed.path}: "
                 "no test is run, nothing is sent")
    read = _read_line(args, prod)
    if read:
        progress.say(f"  {read}")
    findings = evaluate(result)
    annotate(findings, kb.tls, selection)
    prod.accept(findings)
    prod.complete([prod.evidence_of(result, findings, selection)], [result])
    code = _output(args, reports, out, colour, result, findings, selection, None, started)
    return code if code is not None else outcome(result, findings)


def _earlier_notes(then: dict) -> list[str]:
    """The notes of the scan a report is recomputed from: on its probes and its
    configuration review, or those it carried itself if it was recomputed too."""
    def strings(value) -> list[str]:
        return [clean_server_text(x, 1000) for x in value if isinstance(x, str)] \
            if isinstance(value, list) else []
    out = strings(then.get("earlier_notes"))
    probes = then.get("probes")
    if isinstance(probes, dict):
        out += strings(probes.get("notes"))
    config = then.get("config")
    if isinstance(config, dict) and isinstance(config.get("path"), str):
        when = config.get("modified")
        age = f", modified {clean_server_text(when[:10])}" if isinstance(when, str) else ""
        out.append(f"configuration reviewed: {clean_server_text(config['path'])}{age}")
        out += strings(config.get("notes"))
    return out


# What a fleet run takes from the command line. Every other option is a single run's
# (or writes a page and exits), which an inventory gives per system instead: refused
# with --inventory, so that none is silently ignored, an option added later included.
# --timeout and --workers have their own message.
_FLEET_OPTIONS = {"inventory", "inventory_template", "dry_run", "select", "tag", "parallel",
                  "quiet", "no_color", "kb", "tls_kb", "timeout", "workers"}


def _fleet(parser: argparse.ArgumentParser, args) -> int:
    from . import bulk
    from .inventory import InventoryError, load_inventory
    if not args.inventory:
        parser.error("--dry-run, --select, --tag and --parallel: only with --inventory FILE")
    defaults = vars(parser.parse_args([]))
    given = [f"--{d.replace('_', '-')}" if d != "target" else "a target"
             for d in defaults if d not in _FLEET_OPTIONS and getattr(args, d) != defaults[d]]
    if args.timeout != defaults["timeout"] or args.workers != defaults["workers"]:
        given.append("--timeout/--workers (set them in the inventory)")
    if given:
        parser.error(f"with --inventory, the inventory describes each system: "
                     f"{', '.join(given)} cannot be given here")
    if args.parallel is not None and not 1 <= args.parallel <= 32:
        parser.error("--parallel: must be between 1 and 32")
    kb = _load_kb(args)
    if kb is None:
        return EXIT_ERROR
    try:
        inv = load_inventory(args.inventory, kb, names=_names(args.select),
                             tags=_names(args.tag))
        systems = inv.chosen
    except InventoryError as e:
        return _fail(str(e))
    if args.dry_run:
        print(bulk.dry_run(inv, systems))
        return EXIT_OK
    shown = bulk.FleetConsole(sys.stdout, quiet=args.quiet, colour=_colour(args, sys.stdout))
    try:
        fleet = bulk.run_fleet(inv, systems, kb, parallel=args.parallel, console=shown)
    except FileExistsError as e:
        return _fail(f"{e.filename} exists already: a run directory is never reused; "
                     "retry in a second")
    except OSError as e:
        return _fail(f"cannot create the run directory: {e}")
    print(("" if args.quiet else "\n") + bulk.render_table(fleet))
    return fleet.code


def _names(value: str | None) -> list[str] | None:
    if value is None:
        return None
    return [x.strip() for x in value.split(",") if x.strip()]
