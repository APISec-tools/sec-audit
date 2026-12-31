"""--from: recomputing an earlier --json report without testing again."""

import contextlib
import io
import json
import socket
import tempfile
import textwrap
import unittest
import unittest.mock
from pathlib import Path

from tests.test_accept import GOOD
from tests.test_cli import ReferenceReportTests
from tests.workdir import in_temp_dir
from tlsscan.cli import EXIT_ERROR, main
from tlsscan.findings import FINDING_IDS
from tlsscan.recompute import RecomputeError, load_report
from tlsscan.report import render_html


def _no_socket(*a, **k):
    raise AssertionError("a socket was opened")


def run(*args):
    """main() in the current directory, with every socket refused and the scanner
    patched, so that a test fails if --from tests anything."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            unittest.mock.patch("tlsscan.cli.Scanner") as scanner, \
            unittest.mock.patch.object(socket, "create_connection", _no_socket), \
            unittest.mock.patch.object(socket.socket, "connect", _no_socket):
        try:
            code = main(["--no-color", *args])
        except SystemExit as e:  # a usage error
            code = e.code
    scanner.assert_not_called()
    return code, " ".join(out.getvalue().split(" \n")), err.getvalue()


def scan_report(*args) -> tuple[int, Path, Path]:
    """A real tlsscan run (scanner patched with the reference result) in the current
    directory: its exit code and the JSON and HTML reports it wrote."""
    scanner = unittest.mock.Mock()
    scanner.scan.return_value = ReferenceReportTests().result()
    with contextlib.redirect_stdout(io.StringIO()), \
            unittest.mock.patch("tlsscan.cli.Scanner", return_value=scanner):
        code = main(["https://example.test", "--no-color", *args])
    return code, next(Path().glob("tlsscan-example.test-*.json")), \
        next(Path().glob("tlsscan-example.test-*.html"))


def attest(text: str) -> str:
    path = Path("attest.toml")
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return str(path)


PQC = GOOD.replace("server-header", "pqc")
BOTH = PQC + PQC.replace("[findings.pqc]", "[findings.mozilla-intermediate]")


class RecomputeCliTests(unittest.TestCase):
    def test_an_attest_file_changes_the_verdict_without_a_test(self):
        with in_temp_dir():
            code, before, html = scan_report()
            self.assertEqual(code, 1)  # two orange findings: pqc and mozilla-intermediate
            code, out, err = run("--from", str(before), "--attest", attest(BOTH))
            self.assertEqual(code, 0, err)
            self.assertIn("2 accepted", out)
            self.assertIn("no test is run, nothing is sent", out)
            self.assertIn("no test was run and nothing was sent", " ".join(out.split()))
            new = next(Path().glob("tlsscan-recomputed-example.test-443-*.json"))
            data = json.loads(new.read_text())
            page = next(Path().glob("tlsscan-recomputed-example.test-443-*.html")).read_text()
            old = json.loads(before.read_text())
            html = html.resolve()
        self.assertEqual(data["verdict"], "green")
        self.assertEqual(data["started"], old["started"])  # the scan's time, not now
        self.assertEqual(data["recomputed"]["from"], str(before))
        self.assertEqual(data["recomputed"]["html"], str(html))
        self.assertEqual(len(data["recomputed"]["sha256"]), 64)
        self.assertEqual({f["id"]: f["severity"] for f in data["findings"]},
                         {f["id"]: f["severity"] for f in old["findings"]})
        self.assertEqual(data["checks"], old["checks"])
        self.assertEqual(data["protocols"], old["protocols"])
        # The page says it first, and links to the earlier report for the details
        self.assertLess(page.index("Not a live test."), page.index("class='verdict'"))
        self.assertIn(f"href='{html.as_uri()}'", page)
        self.assertNotIn("<h4>Protocols</h4>", page)
        self.assertIn(">recomputed</small>", page)

    def test_a_recomputed_report_can_be_recomputed_again(self):
        with in_temp_dir():
            _, before, _ = scan_report()
            self.assertEqual(run("--from", str(before), "--json", "once.json")[0], 1)
            code, _, err = run("--from", "once.json", "--attest", attest(BOTH), "--json",
                               "twice.json")
            self.assertEqual(code, 0, err)
            data = json.loads(Path("twice.json").read_text())
        self.assertEqual(data["recomputed"]["from"], "once.json")
        self.assertIsNone(data["recomputed"]["html"])  # once.json has no HTML beside it

    def test_an_acceptance_from_the_earlier_run_does_not_carry_over(self):
        with in_temp_dir():
            _, before, _ = scan_report("--attest", attest(BOTH))
            self.assertEqual(json.loads(before.read_text())["verdict"], "green")
            code, _, _ = run("--from", str(before))
        self.assertEqual(code, 1)

    def test_the_product_comes_from_the_report(self):
        with in_temp_dir():
            _, before, _ = scan_report("--product", "wso2-apim")
            code, _, err = run("--from", str(before), "--json", "-")
            self.assertEqual(code, 1, err)
            code, _, err = run("--from", str(before), "--product", "wso2-is")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("scanned with --product wso2-apim", err)

    def test_what_does_not_go_with_it_is_refused(self):
        with in_temp_dir():
            _, before, _ = scan_report()
            for extra in (["https://example.test"], ["--tests", "pqc"], ["--sni", "x.test"],
                          ["--timeout", "2"], ["--workers", "1"], ["--no-ciphers"],
                          ["--compare", str(before)]):
                with self.subTest(extra), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(run("--from", str(before), *extra)[0], EXIT_ERROR)
            self.assertEqual([p.name for p in Path().glob("tlsscan-recomputed-*")], [])

    def test_unusable_reports_exit_3(self):
        with in_temp_dir():
            _, before, _ = scan_report()
            good = json.loads(before.read_text())
            cases = {
                "missing": None,
                "not json": "{",
                "no findings": {"tool": {"name": "tlsscan"}},
                "another tool": {**good, "tool": {"name": "prodscan"}},
                "unknown id": {**good, "findings": [{"id": "made-up", "severity": "red",
                                                     "title": "x"}]},
                "bad severity": {**good, "findings": [{"id": "pqc", "severity": "purple",
                                                       "title": "x"}]},
                "twice": {**good, "findings": good["findings"][:1] * 2},
                "no date": {**good, "started": "yesterday"},
                "bad port": {**good, "target": {**good["target"], "port": "443"}},
            }
            for name, content in cases.items():
                path = Path(f"{name}.json")
                if content is not None:
                    path.write_text(content if isinstance(content, str) else json.dumps(content))
                with self.subTest(name):
                    code, _, err = run("--from", str(path))
                    self.assertEqual(code, EXIT_ERROR)
                    self.assertIn("tlsscan: --from:", err)

    def test_an_edited_report_is_cleaned(self):
        with in_temp_dir():
            _, before, _ = scan_report()
            data = json.loads(before.read_text())
            evil = "\x1b[31m<script>alert(1)</script>\x9b"
            data["findings"][0].update(title=evil, detail=evil, evidence=[evil], fix=evil)
            data["unknown"] = [{"id": evil, "title": evil, "detail": evil}]
            data["target"]["host"] = evil
            data["notes"] = [evil]
            data["tool"]["version"] = evil
            path = Path("edited\x1b.json")
            path.write_text(json.dumps(data))
            code, out, err = run("--from", str(path), "--json", "out.json", "--html",
                                 "out.html")
            report = json.loads(Path("out.json").read_text())
            page = Path("out.html").read_text()
        self.assertNotEqual(code, EXIT_ERROR, err)

        def strings(v):
            if isinstance(v, dict):
                for k, x in v.items():
                    yield k
                    yield from strings(x)
            elif isinstance(v, list):
                for x in v:
                    yield from strings(x)
            elif isinstance(v, str):
                yield v
        for text in [out, err, *strings(report)]:
            self.assertTrue(text.isprintable() or set(text) <= set("\n" + "".join(
                c for c in text if c.isprintable())), repr(text))
        self.assertIn("\\x1b[31m", report["findings"][0]["title"])
        self.assertNotIn("<script>", page)


class LoadReportTests(unittest.TestCase):
    def test_a_large_file_is_refused_before_it_is_read(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "big.json"
            with path.open("wb") as f:
                f.truncate(16 * 1024 * 1024 + 1)
            with self.assertRaises(RecomputeError) as cm:
                load_report(path, "tlsscan", FINDING_IDS)
        self.assertIn("larger than 16 MiB", str(cm.exception))

    def test_the_page_says_where_the_measurements_are_without_the_earlier_html(self):
        with in_temp_dir():
            _, before, html = scan_report()
            html.unlink()
            r = load_report(before, "tlsscan", FINDING_IDS)
        from tlsscan.findings import evaluate
        page = render_html(r, evaluate(r))
        self.assertIn("is in the earlier report, from the scan of", page)
        self.assertNotIn("href='file:", page)


if __name__ == "__main__":
    unittest.main()
