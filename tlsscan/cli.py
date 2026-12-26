"""Command line entry point."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import ssl
import sys
import traceback
from dataclasses import replace
from datetime import date
from pathlib import Path

from . import __version__
from .compare import CompareError, compare, load_baseline
from .completion import attestation_template
from .findings import FINDING_SECTIONS, evaluate
from .kb import KBError, KnowledgeBase, annotate
from .report import render_html, render_text, to_json
from .runner import (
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
)
from .runner import scan as run_scan
from .scanner import SECTIONS, ScanError, Scanner
from .target import SCHEMES, TargetError, host_name_error, parse_target

__all__ = ["EXIT_COULD", "EXIT_ERROR", "EXIT_MUST", "EXIT_OK", "main"]

# --tests names -> scanner sections they need.
TESTS = {
    "versions": {"versions"},
    "ciphers": {"versions", "ciphers"},
    "pqc": {"groups"},
    "http": {"http"},
    "certs": {"certs"},
    "prod-setup": {"prodsetup", "certs"},
}
# Tests "all" leaves out: prod-setup needs --product, and contacts more of the host
# (other ports, admin paths) than a TLS scan does.
NOT_IN_ALL = {"prod-setup"}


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
    parts = []
    if tests_checking(finding_id):
        parts.append(f"checked by the {' or '.join(tests_checking(finding_id))} test")
    if "config" in FINDING_SECTIONS.get(finding_id, set()):
        parts.append("read from a copy of deployment.toml with --config")
    return " or ".join(parts)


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
    unknown = names - TESTS.keys() - {"all"}
    if "all" in names and not unknown:
        tests = Tests((set(TESTS) - NOT_IN_ALL) | (names - {"all"}))
        tests.everything = True
        return tests
    if unknown or not names:
        bad = (f"unknown test(s) {', '.join(_unknown_test_hint(n) for n in sorted(unknown))}; "
               if unknown else "")
        raise argparse.ArgumentTypeError(f"{bad}choose from {', '.join(TESTS)} or all")
    return Tests(names)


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


class _Parser(argparse.ArgumentParser):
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
                msg += " (tlsscan scans one target per run)"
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
    "prod-setup": "the --product's production guidelines (WSO2): default certificate and\n"
                  "             credentials, plain HTTP, admin paths, ports, portal framing;\n"
                  "             not part of all",
}

EXAMPLES = (
    "https://example.com",
    "ldaps://ldap.example.com --tests versions,ciphers",
    "https://localhost:9443 --product wso2-apim --html report.html",
    "https://example.com --json > before.json",
    "https://example.com --compare before.json",
    "https://localhost:9443 --product wso2-is --tests all,prod-setup --config deployment.toml",
    "--product wso2-apim --config deployment.toml --attest answers.toml",
)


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
        *(f"  {name:<10} {what}" for name, what in TEST_HELP.items()),
        "",
        "examples:",
        *(f"  tlsscan {e}" for e in EXAMPLES),
        "",
        *_wrap_items("schemes:", schemes),
        "",
        "exit codes: 0 all green, 1 some orange, 2 some red, 3 no verdict (usage error,",
        "scan failure, or no test reached a result).",
        "",
        "Only scan servers you own or are authorised to test.",
    ])


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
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

    out = ap.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="print JSON instead of text")
    out.add_argument("--html", metavar="FILE", help="also write a standalone HTML report")
    out.add_argument("--compare", metavar="BASELINE",
                     help="compare with an earlier --json report of the same target: "
                          "shows what was fixed, what got worse and what is unchanged")
    out.add_argument("--brief", action="store_true", help="findings only, no detail tables")
    out.add_argument("--no-color", action="store_true", help="plain text output")
    out.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")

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

    prod = ap.add_argument_group(
        "production setup (with --product: wso2-apim, wso2-is)",
        "Report how far a deployment is from the vendor's production security guidelines, "
        "without running anything on the server: network probes (--tests prod-setup), a "
        "review of a copy of its configuration (--config), and your answers for what no "
        "tool can see (--attest).")
    prod.add_argument("--config", metavar="FILE",
                      help="review a copy of the product's deployment.toml (copy it off the "
                           "server first); reports key paths, never values. Works without a "
                           "target")
    prod.add_argument("--attest", metavar="FILE",
                      help="your answers for the checks tlsscan cannot measure "
                           "(start from --attest-template)")
    prod.add_argument("--attest-template", action="store_true",
                      help="print a ready-to-fill attestation file for --product and exit")
    prod.add_argument("--with", dest="with_reports", metavar="REPORT", action="append",
                      default=[],
                      help="an earlier --json report of another component of the same host "
                           "(the API gateway, say), counted in the completion report "
                           "(repeatable)")
    prod.add_argument("--outside", action="store_true",
                      help="this scan runs from outside the DMZ: also check that admin paths "
                           "and internal ports are blocked (TCP connects only)")
    prod.add_argument("--port-offset", type=int, metavar="N",
                      help="the product's port offset (default: from --config, else worked "
                           "out from the target port)")
    prod.add_argument("--deployment", choices=DEPLOYMENTS,
                      help="show only the VM or only the Kubernetes commands in the to-do "
                           "list (default: both)")
    prod.add_argument("--try-default-credentials", action="store_true",
                      help="send ONE request with the product's published default admin "
                           "credentials; never retried, but a failed attempt may count towards "
                           "locking the account")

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
        if p.kind == "product" and kb.prod_profile(p.id) and kb.prod_checks(p.id):
            print(f"    production setup: {len(kb.prod_checks(p.id))} checks")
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
        product = p.kind == "product"
        gaps = sorted(kb.coverage_gaps(p.id) | kb.prod_coverage_gaps(p.id)) if product else []
        status = f"{len(p.fixes)} fixes"
        if product and kb.prod_checks(p.id):
            status += f", {len(kb.prod_checks(p.id))} production checks"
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
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    if not argv:
        # Nothing asked: show the help rather than an error. Still exit 3, not 0:
        # "tlsscan $TARGET" in a CI job with the variable unset must not pass as green.
        parser.print_help()
        return EXIT_ERROR
    args = parser.parse_args(argv)
    if args.inventory_template:
        from .inventory import TEMPLATE
        print(TEMPLATE, end="")
        return EXIT_OK
    if args.inventory or args.dry_run or args.select or args.tag or args.parallel is not None:
        return _fleet(parser, args)
    prod_wanted = bool((args.tests and "prod-setup" in args.tests) or args.config
                       or args.attest or args.attest_template or args.with_reports
                       or args.deployment)
    probe_options = [o for o, on in (("--outside", args.outside),
                                     ("--port-offset", args.port_offset is not None),
                                     ("--try-default-credentials", args.try_default_credentials))
                     if on]
    if probe_options and not (args.tests and "prod-setup" in args.tests):
        parser.error(f"{', '.join(probe_options)}: only with --tests prod-setup")
    if args.port_offset is not None and not 0 <= args.port_offset < 65535:
        parser.error("--port-offset: must be between 0 and 65534")
    if prod_wanted and not args.product:
        parser.error("the production-setup options need --product (wso2-apim or wso2-is)")
    kb: KnowledgeBase | None = None
    if args.list_products or args.check_kb or args.product:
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
    prod = None
    if prod_wanted:
        try:
            if args.attest_template:
                prod = load_prod_setup(kb, args.product)
                print(attestation_template(prod.product, prod.checks, date.today()), end="")
                return EXIT_OK
            prod = load_prod_setup(kb, args.product, config=args.config, attest=args.attest,
                                   with_reports=args.with_reports, deployment=args.deployment)
        except RunError as e:
            print(f"tlsscan: {e}", file=sys.stderr)
            return EXIT_ERROR
    if not args.target and prod is not None and not (args.tests and "prod-setup" in args.tests):
        return _offline(args, kb, prod)
    if not args.target:
        parser.error("a target is required, e.g. tlsscan https://example.com "
                     "(or use --list-products / --check-kb, or --product with --config; "
                     "see --help)")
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
        if "prodsetup" in sections:
            print(f"tlsscan: --tests prod-setup: {target.scheme.name}:// does not carry "
                  "HTTP; scan the product's https:// port", file=sys.stderr)
            return EXIT_ERROR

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

    selection = None
    if args.product:
        try:
            selection = kb.select(args.product, port)
        except KBError as e:
            print(f"tlsscan: {e}", file=sys.stderr)
            return EXIT_ERROR
    if prod is not None:
        try:
            prod.load_reports(host)
        except RunError as e:
            print(f"tlsscan: {e}", file=sys.stderr)
            return EXIT_ERROR

    show_progress = not args.quiet and sys.stderr.isatty()

    def progress(msg: str) -> None:
        if show_progress:
            print(f"\r\033[K  scanning {host}: {msg}…", end="", file=sys.stderr, flush=True)

    try:
        scanner = Scanner(host, port, sni=args.sni, timeout=args.timeout,
                          workers=args.workers, progress=progress, cafile=args.cafile,
                          scheme=target.scheme.name)
        opts = ProbeOptions(outside=args.outside, port_offset=args.port_offset,
                            try_credentials=args.try_default_credentials)
        result = run_scan(scanner, sections, prod, opts, timeout=args.timeout,
                          workers=args.workers, progress=progress)
    except ScanError as e:
        if show_progress:
            print("\r\033[K", end="", file=sys.stderr)
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\ntlsscan: interrupted", file=sys.stderr)
        return 130
    if show_progress:
        print("\r\033[K", end="", file=sys.stderr, flush=True)

    findings = evaluate(result)
    if selection is not None:
        annotate(findings, kb, selection)
    comp = (prod.complete([prod.evidence_of(result, findings, selection)])
            if prod is not None else None)
    code = _output(args, result, findings, selection, baseline, comp)
    return code if code is not None else outcome(result, findings)


def _output(args, result, findings, selection, baseline, comp) -> int | None:
    """Print the report (and write the HTML one). EXIT_ERROR if the HTML file cannot
    be written, else None."""
    cmp = (compare(baseline, args.compare, result, findings, comp)
           if baseline is not None else None)
    if args.json:
        print(json.dumps(to_json(result, findings, selection, cmp, comp), indent=2))
    else:
        colour = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(render_text(result, findings, colour=colour, brief=args.brief, sel=selection,
                          cmp=cmp, comp=comp))
    if args.html:
        path = Path(args.html)
        try:
            path.write_text(render_html(result, findings, selection, cmp, comp),
                            encoding="utf-8")
        except OSError as e:
            print(f"tlsscan: cannot write HTML report: {e}", file=sys.stderr)
            return EXIT_ERROR
        if not args.json:
            print(f"\nHTML report written to {path.resolve()}")
    return None


def _offline(args, kb: KnowledgeBase, prod: ProdSetup) -> int:
    """No target: the configuration review, attestations and earlier reports only."""
    baseline = None
    if args.compare is not None:
        try:
            baseline = load_baseline(args.compare)
        except CompareError as e:
            print(f"tlsscan: --compare: {e}", file=sys.stderr)
            return EXIT_ERROR
    try:
        prod.load_reports(None)
        selection = replace(kb.select(args.product, 0), note="")
    except (RunError, KBError) as e:
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR
    result = offline_result(next(((d.get("target") or {}).get("host")
                                  for _, d in prod.reports), None) or "")
    if prod.config is not None:
        result.config = prod.config
        result.sections.add("config")
    findings = evaluate(result)
    annotate(findings, kb, selection)
    comp = prod.complete([prod.evidence_of(result, findings, selection)])
    code = _output(args, result, findings, selection, baseline, comp)
    return code if code is not None else outcome(result, findings)


# Options of a single scan, which an inventory gives per system instead
_SINGLE_RUN = ("target", "tests", "port", "sni", "cafile", "no_ciphers", "html", "compare",
               "brief", "product", "list_products", "check_kb", "config", "attest",
               "attest_template", "with_reports", "outside", "port_offset", "deployment",
               "try_default_credentials")


def _fleet(parser: argparse.ArgumentParser, args) -> int:
    from . import bulk
    from .inventory import InventoryError, load_inventory
    if not args.inventory:
        parser.error("--dry-run, --select, --tag and --parallel: only with --inventory FILE")
    defaults = vars(parser.parse_args([]))
    given = [f"--{d.replace('_', '-')}" if d != "target" else "a target"
             for d in _SINGLE_RUN if getattr(args, d) != defaults[d]]
    if args.timeout != defaults["timeout"] or args.workers != defaults["workers"]:
        given.append("--timeout/--workers (set them in the inventory)")
    if given:
        parser.error(f"with --inventory, the inventory describes each system: "
                     f"{', '.join(given)} cannot be given here")
    if args.parallel is not None and not 1 <= args.parallel <= 32:
        parser.error("--parallel: must be between 1 and 32")
    kb = KnowledgeBase.load(args.kb)
    if kb.errors:
        for e in kb.errors:
            print(f"tlsscan: knowledge base: {e}", file=sys.stderr)
        return EXIT_ERROR
    try:
        inv = load_inventory(args.inventory, kb)
        systems = inv.select(_names(args.select), _names(args.tag))
    except InventoryError as e:
        print(f"tlsscan: {e}", file=sys.stderr)
        return EXIT_ERROR
    if args.dry_run:
        print(bulk.dry_run(inv, systems))
        return EXIT_OK
    try:
        fleet = bulk.run_fleet(inv, systems, kb, parallel=args.parallel,
                               log=bulk.log_to_stderr(args.quiet or not sys.stderr.isatty()))
    except FileExistsError as e:
        print(f"tlsscan: {e.filename} exists already: a run directory is never reused; "
              "retry in a second", file=sys.stderr)
        return EXIT_ERROR
    except OSError as e:
        print(f"tlsscan: cannot create the run directory: {e}", file=sys.stderr)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(bulk.summary(fleet), indent=2))
    else:
        print(bulk.render_table(fleet))
    return fleet.code


def _names(value: str | None) -> list[str] | None:
    if value is None:
        return None
    return [x.strip() for x in value.split(",") if x.strip()]
