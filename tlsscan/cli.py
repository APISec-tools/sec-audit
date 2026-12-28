"""Command line entry point."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import ssl
import sys
import traceback
from pathlib import Path

from . import __version__
from .compare import CompareError, compare, load_baseline
from .findings import FINDING_SECTIONS, Severity, evaluate, unknowns, verdict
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
    "https://example.com --json > before.json",
    "https://example.com --compare before.json",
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
        *(f"  {name:<9} {what}" for name, what in TEST_HELP.items()),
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
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    if not argv:
        # Nothing asked: show the help rather than an error. Still exit 3, not 0:
        # "tlsscan $TARGET" in a CI job with the variable unset must not pass as green.
        parser.print_help()
        return EXIT_ERROR
    args = parser.parse_args(argv)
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
    if not args.target:
        parser.error("a target is required, e.g. tlsscan https://example.com "
                     "(or use --list-products / --check-kb; see --help)")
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
