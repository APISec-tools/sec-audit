"""Command line entry point."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import ssl
import sys
import traceback
from datetime import UTC, datetime

from . import __version__
from .accept import AcceptanceError, apply_acceptances, load_acceptances
from .compare import CompareError, compare, load_baseline
from .findings import FINDING_IDS, FINDING_SECTIONS, Severity, evaluate, unknowns, verdict
from .kb import KBError, KnowledgeBase, annotate
from .output import (
    DEFAULT,
    OutputError,
    console,
    default_stem,
    finish,
    plan_reports,
    use_colour,
    write_page,
    write_reports,
)
from .kbview import render_kb_html
from .progress import Progress
from .recompute import RecomputeError, load_report, product_of
from .report import render_html, render_summary, to_json
from .scanner import FROM_COMMAND_LINE, FROM_DEFAULT, SECTIONS, RunOption, ScanError, Scanner
from .target import SCHEMES, TargetError, host_name_error, parse_target
from .text import clean_server_text

EXIT_OK, EXIT_COULD, EXIT_MUST, EXIT_ERROR = 0, 1, 2, 3

# --tests names -> scanner sections they need.
TESTS = {
    "versions": {"versions"},
    "ciphers": {"versions", "ciphers"},
    "pqc": {"groups"},
    "http": {"http"},
    "certs": {"certs"},
}


class Tests(set):
    """Test names from --tests. `everything` is True for 'all', so that a test the
    target's protocol cannot run is skipped rather than refused."""
    everything = False


def close_match(word: str, choices) -> str | None:
    """The choice `word` is most likely a misspelling of, or None."""
    match = difflib.get_close_matches(word, list(choices), n=1, cutoff=0.6)
    return match[0] if match else None


def tests_checking(finding_id: str) -> list[str]:
    """The --tests names whose sections evaluate `finding_id`."""
    sections = FINDING_SECTIONS.get(finding_id, set())
    return [t for t, needs in TESTS.items() if needs & sections]


def _checked_by(finding_id: str) -> str:
    return f"checked by the {' or '.join(tests_checking(finding_id))} test"


def _unknown_test_hint(name: str) -> str:
    """'cert' -> "cert (did you mean certs?)"; 'hsts' names the test that checks it."""
    if name in FINDING_SECTIONS:
        return f"{name} (a finding, {_checked_by(name)})"
    test = close_match(name, [*TESTS, "all"])
    if test:
        return f"{name} (did you mean {test}?)"
    finding = close_match(name, FINDING_SECTIONS)
    if finding:
        return f"{name} (did you mean the finding {finding}? It is {_checked_by(finding)})"
    return name


def parse_tests(value: str) -> Tests:
    """'pqc,versions' (commas and/or spaces; 'all' for everything) -> test names."""
    names = {t.strip().lower() for t in value.replace(" ", ",").split(",") if t.strip()}
    if "all" in names:
        tests = Tests(TESTS)
        tests.everything = True
        return tests
    unknown = names - TESTS.keys()
    if unknown or not names:
        bad = (f"unknown test(s) {', '.join(_unknown_test_hint(n) for n in sorted(unknown))}; "
               if unknown else "")
        raise argparse.ArgumentTypeError(f"{bad}choose from {', '.join(TESTS)} or all")
    return Tests(names)


def tests_text(tests: set[str] | None) -> str:
    """'all', or the tests picked, in TESTS order: how the reports name a selection."""
    if not tests or getattr(tests, "everything", False):
        return "all"
    return ",".join(t for t in TESTS if t in tests)


def setting(name: str, value: object, source: str) -> RunOption:
    """A setting of the run for the reports. Its value may be a path or a name the
    user typed: it is cleaned like any text a report shows."""
    return RunOption(name, clean_server_text(str(value)), source)


def scan_settings(values: dict, source) -> list[RunOption]:
    """The TLS tests' settings (tests, sni, cafile, timeout, workers) as the reports
    show them, a default in words; `source(name)` says where each came from."""
    sni = values.get("sni")
    shown = {"tests": tests_text(values.get("tests")),
             "sni": "the host name" if sni is None else (sni or "none sent"),
             "cafile": values.get("cafile") or "the system CA store",
             "timeout": f"{values['timeout']:g} s",
             "workers": values["workers"]}
    return [setting(k, v, source(k)) for k, v in shown.items()]


def command_line_source(parser: argparse.ArgumentParser, args: argparse.Namespace,
                        dests: dict[str, str] | None = None):
    """source(name) for settings from the command line: FROM_COMMAND_LINE when the
    option was set, else FROM_DEFAULT. `dests` maps a setting's name to its argparse dest
    when they differ."""
    dests = dests or {}
    return lambda name: (FROM_COMMAND_LINE if options_given(parser, args,
                                                            [dests.get(name, name)])
                         else FROM_DEFAULT)


def sections_for(tests: set[str]) -> set[str]:
    return set().union(*(TESTS[t] for t in tests))


def check_cafile(path: str) -> str | None:
    """Why `path` cannot serve as --cafile, or None if it holds a CA certificate.

    Checked before scanning: a bad file would otherwise only turn the trust check
    into "unknown", and the scan could still exit 0 without verifying the chain.
    """
    if not path.strip():
        # An unset variable in a CI job ("--cafile $CA_BUNDLE"): refuse it rather
        # than silently verifying against the system CA store instead.
        return "the path is empty"
    if not os.path.isfile(path):
        return f"{path} is not a file"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.load_verify_locations(cafile=path)
    except (OSError, ssl.SSLError) as e:
        return f"cannot load {path}: {e}"
    if not ctx.cert_store_stats().get("x509", 0):
        return f"{path} holds no PEM certificate"
    return None


class Parser(argparse.ArgumentParser):
    """argparse exits with status 2 on a usage error, which tlsscan uses for "red".

    It also suggests the option a misspelled one was meant to be (argparse's own
    suggestions arrive only in Python 3.14, and do not cover unknown options).
    """

    def error(self, message: str):
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")

    def long_options(self) -> list[str]:
        return [s for a in self._actions for s in a.option_strings if s.startswith("--")]

    def option_hint(self, word: str) -> str | None:
        """The option `word` (with or without dashes) is most likely meant to be."""
        options = self.long_options()
        if word.startswith("-"):
            return close_match(word.partition("=")[0], options)
        bare = word.lower()
        if bare in TESTS:
            return f"--tests {bare}"
        named = {o[2:]: o for o in options}
        match = close_match(bare, named)
        return named[match] if match else None

    def parse_args(self, args=None, namespace=None):
        ns, extras = self.parse_known_args(args, namespace)
        if extras:
            msg = f"unrecognized arguments: {' '.join(extras)}"
            if any("://" in e for e in extras):
                msg += f" ({self.prog} scans one target per run)"
            # "--tset pqc": pqc is the misspelled option's value, not a word to explain.
            words = [e for e in extras if e.startswith("-")] or \
                    [e for e in extras if "://" not in e]
            hints = [(e, h) for e in words if (h := self.option_hint(e))]
            if len(hints) == 1:
                msg += f"; did you mean {hints[0][1]}?"
            elif hints:
                msg += "; did you mean " + ", ".join(f"{h} for {e}" for e, h in hints) + "?"
            self.error(msg)
        return ns


# What each --tests name covers, for the help.
TEST_HELP = {
    "versions": "protocol versions, secure renegotiation, TLS compression",
    "ciphers": "cipher suites, forward secrecy, server order, DH parameters",
    "pqc": "key exchange groups, including post-quantum hybrids",
    "http": "Server / X-Powered-By headers and HSTS (https:// and wss:// only)",
    "certs": "certificate expiry, host name, key, signature and chain trust",
}

EXAMPLES = (
    "https://example.com",
    "ldaps://ldap.example.com --tests versions,ciphers",
    "https://localhost:9443 --product wso2-apim --html report.html",
    "https://example.com --json before.json",
    "https://example.com --compare before.json",
    "https://example.com --attest attest.toml",
    "--from tlsscan-example.com-443-20261230T101502Z.json --attest attest.toml",
)

# What --from leaves out: a target, and the options that say how to test it
SCAN_OPTIONS = ("tests", "port", "sni", "cafile", "no_ciphers", "timeout", "workers")


def _wrap_items(head: str, items: list[str], width: int = 78) -> list[str]:
    """head + comma-separated items, wrapped between items, never inside one."""
    lines, line = [], head
    for i, item in enumerate(items):
        piece = item + ("," if i < len(items) - 1 else ".")
        if len(line) + 1 + len(piece) > width:
            lines.append(line)
            line = "  " + piece
        else:
            line += " " + piece
    return lines + [line]


def _epilog() -> str:
    schemes = [f"{s.name} ({s.port or 'port required'})" for s in SCHEMES.values()]
    return "\n".join([
        "tests (--tests, default all):",
        *(f"  {name:<9} {what}" for name, what in TEST_HELP.items()),
        "",
        "The reports go to files: tlsscan-HOST-PORT-TIME.html and .json in the current",
        "directory, or only the one --html or --json names. stdout shows the progress",
        "(-q: none), then a summary.",
        "",
        "examples:",
        *(f"  tlsscan {e}" for e in EXAMPLES),
        "",
        *_wrap_items("schemes:", schemes),
        "",
        "exit codes: 0 all green, 1 some orange, 2 some red, 3 no verdict (usage error,",
        "scan failure, or no test reached a result). Accepted risks (--attest) do not count.",
        "",
        "Only scan servers you own or are authorised to test.",
    ])


def build_parser() -> argparse.ArgumentParser:
    ap = Parser(
        prog="tlsscan",
        description="Scan a TLS server (protocol versions, cipher suites, post-quantum key\n"
                    "exchange, server-identifying HTTP headers and HSTS, and the server\n"
                    "certificate) against Mozilla's Intermediate profile, with a\n"
                    "red/orange/green report.",
        epilog=_epilog(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("target", nargs="?",
                    help="scheme://host[:port], e.g. https://example.com or "
                         "ldaps://ldap.example.com; the scheme names the protocol on the port")
    ap.add_argument("--version", action="version", version=f"tlsscan {__version__}")

    scan = ap.add_argument_group("scan")
    scan.add_argument("--tests", type=parse_tests, metavar="LIST",
                      help=f"comma-separated tests to run: {', '.join(TESTS)} "
                           "(default: all, listed below), e.g. --tests pqc,versions")
    scan.add_argument("-p", "--port", type=int,
                      help="port (default: the scheme's, e.g. 443 for https, 636 for ldaps)")
    scan.add_argument("--sni", help="server name to send (default: the host; '' to send none)")
    scan.add_argument("--cafile", metavar="FILE",
                      help="verify the certificate chain against this PEM CA bundle instead "
                           "of the system CA store (for internal CAs)")
    scan.add_argument("--no-ciphers", action="store_true", help="skip cipher enumeration")
    scan.add_argument("--timeout", type=float, default=5.0,
                      help="seconds per connection (default 5)")
    scan.add_argument("--workers", type=int, default=4,
                      help="parallel connections (default 4; lower it for fragile servers)")

    out = ap.add_argument_group("output (the reports always go to files, both of them unless "
                                "one is named; stdout shows the progress, then a summary)")
    out.add_argument("--html", metavar="FILE", nargs="?", const=DEFAULT,
                     help="write only the HTML report, to FILE (default name: "
                          "tlsscan-HOST-PORT-TIME.html). '-' writes it to stdout")
    out.add_argument("--json", metavar="FILE", nargs="?", const=DEFAULT,
                     help="write only the JSON report, to FILE (default name: "
                          "tlsscan-HOST-PORT-TIME.json), for --compare. '-' writes it to "
                          "stdout; the progress and the summary then go to stderr")
    out.add_argument("--compare", metavar="BASELINE",
                     help="compare with an earlier --json report of the same target: "
                          "shows what was fixed, what got worse and what is unchanged")
    out.add_argument("--attest", metavar="FILE",
                     help="the attest file: accepted risks, i.e. red or orange findings, by "
                          "id, that someone accepted until a date, with a reason; they are "
                          "reported apart and do not count toward the verdict or the exit "
                          "code")
    out.add_argument("--from", dest="recompute", metavar="REPORT",
                     help="recompute an earlier --json report instead of testing: its "
                          "findings as measured then, with the --attest file and the "
                          "knowledge base applied again; nothing is sent, and the reports "
                          "say so")
    out.add_argument("--no-color", action="store_true", help="plain text output")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="no progress: only the summary and the report paths")

    kb = ap.add_argument_group("product fixes (knowledge base)")
    kb.add_argument("--product", metavar="ID[:COMPONENT]",
                    help="add product-specific fixes from the knowledge base, e.g. wso2-apim "
                         "or wso2-apim:gateway (see --list-products)")
    kb.add_argument("--list-products", action="store_true",
                    help="list knowledge-base products and exit")
    kb.add_argument("--kb", metavar="DIR", action="append", default=[],
                    help="extra knowledge-base directory (repeatable; also $TLSSCAN_KB). "
                         "Later directories override earlier ones by product id")
    kb.add_argument("--check-kb", action="store_true",
                    help="validate the knowledge-base files and exit (1 on errors)")
    kb.add_argument("--kb-html", metavar="FILE",
                    help="write the knowledge base as a readable HTML catalogue (every "
                         "product and fix, the finding ids) to FILE ('-': stdout) and exit")
    return ap


def list_products(kb: KnowledgeBase) -> int:
    for p in sorted(kb.products.values(), key=lambda p: (p.kind != "product", p.id)):
        kind = "  (shared stack)" if p.kind == "stack" else ""
        print(f"{p.id}{kind}")
        print(f"    {p.name}" + (f", {p.versions}" if p.versions else ""))
        for c in p.components:
            ports = ", ".join(map(str, c.ports)) or "any port"
            print(f"    component {p.id}:{c.id}  ports {ports}  {c.name}")
        if p.extends:
            print(f"    extends {', '.join(p.extends)}")
        print(f"    {len(p.fixes)} fixes, reviewed {p.reviewed or 'n/a'}, file {p.path}")
        for old in p.overrides:
            print(f"    overrides {old}")
    for e in kb.errors:
        print(f"warning: {e}", file=sys.stderr)
    return 0


def check_kb(kb: KnowledgeBase) -> int:
    print("Knowledge-base directories, in load order:")
    for d in kb.dirs:
        print(f"  {'✓' if d.is_dir() else '·'} {d}")
    print()
    for p in sorted(kb.products.values(), key=lambda p: p.id):
        gaps = sorted(kb.coverage_gaps(p.id)) if p.kind == "product" else []
        status = f"{len(p.fixes)} fixes"
        if gaps:
            status += f"; no fix yet for: {', '.join(gaps)}"
        print(f"  {p.id:<30} {status}")
    if kb.errors:
        print(f"\n{len(kb.errors)} error(s):")
        for e in kb.errors:
            print(f"  {e}")
        return 1
    print("\nNo errors.")
    return 0


def write_standalone_page(path: str, text: str, tool: str = "tlsscan") -> int:
    """Write a standalone page (--kb-html) and say where; exit 0, or 3 if it cannot."""
    try:
        written = write_page(path, text)
    except OutputError as e:
        print(f"{tool}: {e}", file=sys.stderr)
        return EXIT_ERROR
    if written:
        print(f"Written: {written}")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Run tlsscan. Exit codes 0, 1 and 2 are verdicts, so every failure exits 3.

    An uncaught exception would make Python exit 1, which reads as "orange".
    """
    try:
        return _main(argv)
    except KeyboardInterrupt:
        print("\ntlsscan: interrupted", file=sys.stderr)
        return 130
    except Exception:  # noqa: BLE001 - any bug must not look like a verdict
        traceback.print_exc()
        print("tlsscan: internal error; no verdict (exit 3)", file=sys.stderr)
        return EXIT_ERROR


def _main(argv: list[str] | None) -> int:
    started = datetime.now(UTC)
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    if not argv:
        # Nothing asked: show the help rather than an error. Still exit 3, not 0:
        # "tlsscan $TARGET" in a CI job with the variable unset must not pass as green.
        parser.print_help()
        return EXIT_ERROR
    args = parser.parse_args(argv)
    kb: KnowledgeBase | None = None
    if args.list_products or args.check_kb or args.product or args.kb_html:
        kb = KnowledgeBase.load(args.kb)
        if args.check_kb:
            return check_kb(kb)
        if args.list_products:
            return list_products(kb)
        if kb.errors:
            for e in kb.errors:
                print(f"tlsscan: knowledge base: {e}", file=sys.stderr)
            print("tlsscan: fix these, or check them with --check-kb", file=sys.stderr)
            return EXIT_ERROR
        if args.kb_html:
            return write_standalone_page(args.kb_html, render_kb_html(kb))
    if args.recompute:
        return _recompute(parser, args, kb, started)
    if not args.target:
        parser.error("a target is required, e.g. tlsscan https://example.com "
                     "(or use --from / --list-products / --check-kb; see --help)")
    if not any(c in args.target for c in ":/."):
        # A bare word: an option typed without its dashes ("list-products", "help")?
        hint = parser.option_hint(args.target)
        if hint:
            parser.error(f"{args.target!r} is not a target (a target looks like "
                         f"https://example.com); did you mean {hint}?")
    try:
        target = parse_target(args.target, args.port)
    except TargetError as e:
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR
    host, port = target.host, target.port

    sections = sections_for(args.tests) if args.tests else set(SECTIONS)
    if args.no_ciphers:
        sections.discard("ciphers")
    if not target.scheme.http:
        # The header check sends GET /: only for protocols that carry HTTP.
        if args.tests and "http" in args.tests and not args.tests.everything:
            print(f"tlsscan: --tests http: {target.scheme.name}:// "
                  f"({target.scheme.protocol}) does not carry HTTP", file=sys.stderr)
            return EXIT_ERROR
        sections.discard("http")

    if args.sni:
        problem = host_name_error(args.sni)
        if problem:
            print(f"tlsscan: --sni: {problem}", file=sys.stderr)
            return EXIT_ERROR

    if args.cafile is not None:
        problem = check_cafile(args.cafile)
        if problem:
            print(f"tlsscan: --cafile: {problem}", file=sys.stderr)
            return EXIT_ERROR

    baseline = None
    if args.compare:
        try:
            baseline = load_baseline(args.compare)
        except CompareError as e:
            print(f"tlsscan: --compare: {e}", file=sys.stderr)
            return EXIT_ERROR

    acceptances = None
    if args.attest:
        try:
            acceptances = load_acceptances(args.attest, FINDING_IDS)
        except AcceptanceError as e:
            print(f"tlsscan: --attest: {e}", file=sys.stderr)
            return EXIT_ERROR
        for note in acceptances.notes:
            print(f"tlsscan: --attest: {note}", file=sys.stderr)

    selection = None
    if args.product:
        try:
            selection = kb.select(args.product, port)
        except KBError as e:
            print(f"tlsscan: {e}", file=sys.stderr)
            return EXIT_ERROR

    try:
        reports = plan_reports(args.html, args.json, default_stem("tlsscan", f"{host}-{port}",
                                                                 started))
    except OutputError as e:
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR

    out = console(reports)
    colour = use_colour(args.no_color, out)
    progress = Progress(out, live=out.isatty(), quiet=args.quiet, colour=colour)
    product = f" ({selection.product.name})" if selection is not None else ""
    progress.say(f"tlsscan: {target}{product}")
    read = [f"{args.attest} (attest file, {len(acceptances.entries)} accepted risks)"
            ] if acceptances else []
    read += [f"{args.compare} (baseline)"] if args.compare else []
    if read:
        progress.say("  read " + ", ".join(read))
    try:
        with progress:
            progress("connecting")
            scanner = Scanner(host, port, sni=args.sni, timeout=args.timeout,
                              workers=args.workers, progress=progress, cafile=args.cafile,
                              scheme=target.scheme.name)
            result = scanner.scan(sorted(sections))
    except ScanError as e:
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR

    source = command_line_source(parser, args)
    result.options = scan_settings(vars(args), source) + (
        [setting("no_ciphers", "yes: cipher suites not enumerated", FROM_COMMAND_LINE)]
        if args.no_ciphers else []) + [
        setting(name, getattr(args, name) or "none", source(name))
        for name in ("product", "attest", "compare")]
    findings = evaluate(result)
    if selection is not None:
        annotate(findings, kb, selection)
    if acceptances is not None:
        apply_acceptances(findings, acceptances.entries)

    cmp = compare(baseline, args.compare, result, findings) if baseline is not None else None

    try:
        written = write_reports(reports, {
            "json": lambda: json.dumps(to_json(result, findings, selection, cmp), indent=2),
            "html": lambda: render_html(result, findings, selection, cmp)})
    except OutputError as e:
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR
    finish(out, render_summary(result, findings, colour, selection, cmp), written,
           (datetime.now(UTC) - started).total_seconds(), quiet=args.quiet)

    return _exit_code(result, findings)


def _exit_code(result, findings) -> int:
    if not any(result.protocols.values()):
        return EXIT_ERROR
    if not findings and unknowns(result):
        return EXIT_ERROR  # nothing could be concluded
    return {Severity.OK: EXIT_OK, Severity.COULD: EXIT_COULD,
            Severity.MUST: EXIT_MUST}[verdict(findings)]


def options_given(parser: argparse.ArgumentParser, args: argparse.Namespace,
                  dests) -> list[str]:
    """The options among `dests` that the command line set (as --name), for refusing
    those that do not go with another one. A tool's parser may lack some of them."""
    return [f"--{d.replace('_', '-')}" for d in dests
            if hasattr(args, d) and getattr(args, d) != parser.get_default(d)]


# Where a recompute's own settings came from: they replace the earlier scan's
RECOMPUTE_GIVEN, RECOMPUTE_DEFAULT = "command line of the recompute", "default of the recompute"


def recompute_settings(earlier: list[RunOption], now: dict[str, RunOption]) -> list[RunOption]:
    """The earlier scan's settings, with those the recompute sets itself (`now`, by
    name) in their place, or added at the end."""
    now = dict(now)
    out = [now.pop(o.name, o) for o in earlier]
    return out + list(now.values())


def _recompute(parser, args, kb: KnowledgeBase | None, started: datetime) -> int:
    """--from: the earlier report's findings, with the attest file and the knowledge
    base applied again. Every input is read and checked; no socket is opened."""
    if args.target:
        parser.error("--from recomputes an earlier report: give no target")
    refused = options_given(parser, args, SCAN_OPTIONS)
    if refused:
        parser.error(f"--from runs no test: {', '.join(refused)} cannot be used with it")
    if args.compare:
        parser.error("--from cannot be used with --compare: compare the earlier report "
                     "itself (--compare), it holds the same measurements")
    try:
        result = load_report(args.recompute, "tlsscan", FINDING_IDS)
    except RecomputeError as e:
        print(f"tlsscan: --from: {e}", file=sys.stderr)
        return EXIT_ERROR
    then = product_of(result.recomputed.data)
    if args.product and then and args.product.split(":")[0] != then.split(":")[0]:
        print(f"tlsscan: --product {args.product}: the earlier report was scanned with "
              f"--product {then}; leave --product out to use it", file=sys.stderr)
        return EXIT_ERROR
    product = args.product or then
    selection = None
    if product:
        kb = kb or KnowledgeBase.load(args.kb)
        if kb.errors:
            for err in kb.errors:
                print(f"tlsscan: knowledge base: {err}", file=sys.stderr)
            return EXIT_ERROR
        try:
            selection = kb.select(product, result.port)
        except KBError as e:
            print(f"tlsscan: {e}", file=sys.stderr)
            return EXIT_ERROR
    acceptances = None
    if args.attest:
        try:
            acceptances = load_acceptances(args.attest, FINDING_IDS)
        except AcceptanceError as e:
            print(f"tlsscan: --attest: {e}", file=sys.stderr)
            return EXIT_ERROR
        for note in acceptances.notes:
            print(f"tlsscan: --attest: {note}", file=sys.stderr)
    try:
        reports = plan_reports(args.html, args.json, default_stem(
            "tlsscan", f"recomputed-{result.host}-{result.port}", started))
    except OutputError as e:
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR

    out = console(reports)
    colour = use_colour(args.no_color, out)
    progress = Progress(out, live=out.isatty(), quiet=args.quiet, colour=colour)
    progress.say(f"tlsscan: recomputing {result.recomputed.path}: no test is run, "
                 "nothing is sent")
    if acceptances is not None:
        progress.say(f"  read {args.attest} (attest file, {len(acceptances.entries)} "
                     "accepted risks)")
    result.options = recompute_settings(result.options, {
        "attest": setting("attest", args.attest or "none",
                          RECOMPUTE_GIVEN if args.attest else RECOMPUTE_DEFAULT),
        **({"product": setting("product", args.product, RECOMPUTE_GIVEN)}
           if args.product else {})})
    findings = evaluate(result)
    if selection is not None:
        annotate(findings, kb, selection)
    if acceptances is not None:
        apply_acceptances(findings, acceptances.entries)
    try:
        written = write_reports(reports, {
            "json": lambda: json.dumps(to_json(result, findings, selection), indent=2),
            "html": lambda: render_html(result, findings, selection)})
    except OutputError as e:
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR
    finish(out, render_summary(result, findings, colour, selection), written,
           (datetime.now(UTC) - started).total_seconds(), quiet=args.quiet)
    return _exit_code(result, findings)
