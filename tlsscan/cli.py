"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import traceback
from pathlib import Path

from . import __version__
from .compare import CompareError, compare, load_baseline
from .findings import Severity, evaluate, unknowns, verdict
from .kb import KBError, KnowledgeBase, annotate
from .report import render_html, render_text, to_json
from .scanner import SECTIONS, ScanError, Scanner
from .target import SCHEMES, TargetError, host_name_error, parse_target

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


def parse_tests(value: str) -> Tests:
    """'pqc,versions' (commas and/or spaces; 'all' for everything) -> test names."""
    names = {t.strip().lower() for t in value.replace(" ", ",").split(",") if t.strip()}
    if "all" in names:
        tests = Tests(TESTS)
        tests.everything = True
        return tests
    unknown = names - TESTS.keys()
    if unknown or not names:
        bad = f"unknown test(s) {', '.join(sorted(unknown))}; " if unknown else ""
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
    """argparse exits with status 2 on a usage error, which tlsscan uses for "red"."""

    def error(self, message: str):
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="tlsscan",
        description="Scan a TLS server: protocol versions, cipher suites, "
                    "post-quantum key exchange, server-identifying HTTP headers and the "
                    "server certificate, with a red/orange/green report.",
        epilog="Schemes: " + ", ".join(f"{s.name} ({s.port or 'port required'})"
                                       for s in SCHEMES.values())
               + ". Exit codes: 0 all green, 1 some orange, 2 some red, 3 scan failed.",
    )
    ap.add_argument("target", nargs="?",
                    help="scheme://host[:port], e.g. https://example.com or "
                         "ldaps://ldap.example.com; the scheme names the protocol on the port")
    ap.add_argument("-p", "--port", type=int,
                    help="port (default: the scheme's, e.g. 443 for https, 636 for ldaps)")
    ap.add_argument("--sni", help="server name to send (default: the host; '' to send none)")
    ap.add_argument("--timeout", type=float, default=5.0, help="seconds per connection (default 5)")
    ap.add_argument("--workers", type=int, default=4,
                    help="parallel connections (default 4; lower it for fragile servers)")
    ap.add_argument("--tests", type=parse_tests, metavar="LIST",
                    help="comma-separated tests to run: versions, ciphers, pqc, http, certs "
                         "(default: all), e.g. --tests pqc,versions")
    ap.add_argument("--no-ciphers", action="store_true", help="skip cipher enumeration")
    ap.add_argument("--cafile", metavar="FILE",
                    help="verify the certificate chain against this PEM CA bundle instead "
                         "of the system CA store (for internal CAs)")
    ap.add_argument("--product", metavar="ID[:COMPONENT]",
                    help="add product-specific fixes from the knowledge base, e.g. wso2-apim "
                         "or wso2-apim:gateway (see --list-products)")
    ap.add_argument("--kb", metavar="DIR", action="append", default=[],
                    help="extra knowledge-base directory (repeatable; also $TLSSCAN_KB). "
                         "Later directories override earlier ones by product id")
    ap.add_argument("--list-products", action="store_true",
                    help="list knowledge-base products and exit")
    ap.add_argument("--check-kb", action="store_true",
                    help="validate the knowledge-base files and exit (1 on errors)")
    ap.add_argument("--compare", metavar="BASELINE",
                    help="compare with an earlier --json report of the same target: "
                         "shows what was fixed, what got worse and what is unchanged")
    ap.add_argument("--html", metavar="FILE", help="also write a standalone HTML report")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--brief", action="store_true", help="findings only, no detail tables")
    ap.add_argument("--no-color", action="store_true", help="plain text output")
    ap.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")
    ap.add_argument("--version", action="version", version=f"tlsscan {__version__}")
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
    args = build_parser().parse_args(argv)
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
    if not args.target:
        build_parser().error("a target is required (or use --list-products / --check-kb)")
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

    selection = None
    if args.product:
        try:
            selection = kb.select(args.product, port)
        except KBError as e:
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
        result = scanner.scan(sorted(sections))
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

    cmp = compare(baseline, args.compare, result, findings) if baseline is not None else None

    if args.json:
        print(json.dumps(to_json(result, findings, selection, cmp), indent=2))
    else:
        colour = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(render_text(result, findings, colour=colour, brief=args.brief, sel=selection,
                          cmp=cmp))

    if args.html:
        path = Path(args.html)
        try:
            path.write_text(render_html(result, findings, selection, cmp), encoding="utf-8")
        except OSError as e:
            print(f"tlsscan: cannot write HTML report: {e}", file=sys.stderr)
            return EXIT_ERROR
        if not args.json:
            print(f"\nHTML report written to {path.resolve()}")

    if not any(result.protocols.values()):
        return EXIT_ERROR
    if not findings and unknowns(result):
        return EXIT_ERROR  # nothing could be concluded
    return {Severity.OK: EXIT_OK, Severity.COULD: EXIT_COULD,
            Severity.MUST: EXIT_MUST}[verdict(findings)]
