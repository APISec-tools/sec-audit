"""The settings a run used, and where each came from, in every report: so that a
test left out by an option is easy to spot."""

import contextlib
import io
import json
import os
import unittest
import unittest.mock
from pathlib import Path

from tests import test_cli
from tests.test_recompute import run, scan_report
from tests.workdir import in_temp_dir
from tlsscan.cli import RECOMPUTE_DEFAULT, RECOMPUTE_GIVEN, main, recompute_settings
from tlsscan.scanner import FROM_COMMAND_LINE, FROM_DEFAULT, RunOption

NAMES = ["tests", "sni", "cafile", "timeout", "workers", "product", "attest", "compare"]


def options(data: dict) -> dict[str, tuple[str, str]]:
    return {o["name"]: (o["value"], o["source"]) for o in data["options"]}


def options_block(text: str) -> str:
    """The console summary's Options line, with its wrapped continuation lines."""
    lines = text.splitlines()
    i = next(n for n, x in enumerate(lines) if x.startswith("Options: "))
    block = [lines[i]]
    for x in lines[i + 1:]:
        if not x.startswith("  "):
            break
        block.append(x.strip())
    return " ".join(block)


class WrapTests(unittest.TestCase):
    def test_console_lines_never_cut_an_id_or_a_path(self):
        """Wrapped at spaces only: an id, path or URL can be copied whole from the
        terminal, even one longer than the line."""
        from unittest import mock

        from tests.test_findings import make
        from tlsscan.constants import TLS13
        from tlsscan.findings import evaluate
        from tlsscan.report import render_summary
        from tlsscan.scanner import RunOption
        r = make({TLS13})
        long = "/very-long-directory-name/" * 6 + "deployment.toml"
        r.options = [RunOption(f"opt-{i}", f"value-with-hyphens-{i}", "command line")
                     for i in range(12)] + [RunOption("config", long, "command line")]
        with mock.patch("shutil.get_terminal_size", return_value=os.terminal_size((60, 20))):
            text = render_summary(r, evaluate(r), colour=False)
        block = options_block(text)
        self.assertIn(long, block.split())
        for i in range(12):
            self.assertIn(f"value-with-hyphens-{i}", block.split())


class RunOptionTests(unittest.TestCase):
    def test_a_default_run_lists_every_setting_as_default(self):
        with in_temp_dir():
            _, json_path, html_path = scan_report()
            data = json.loads(json_path.read_text())
            page = html_path.read_text()
        self.assertEqual([o["name"] for o in data["options"]], NAMES)
        self.assertEqual({s for _, s in options(data).values()}, {FROM_DEFAULT})
        self.assertEqual(options(data)["tests"], ("all", FROM_DEFAULT))
        self.assertEqual(options(data)["cafile"], ("the system CA store", FROM_DEFAULT))
        # The header names the tests even at their default, and links to the table
        self.assertIn("<div class='meta'>Options: tests all (default) · "
                      "<a href='#options'>every option</a></div>", page)
        self.assertIn("<a href='#options'>Options</a>", page)
        table = page.split("<h2 id='options'>Run options</h2>")[1].split("</table>")[0]
        self.assertIn("<td>the host name</td><td>default</td>", table)
        self.assertLess(page.index("id='options'"), page.index("id='details'"))

    def test_options_given_say_so_in_every_report(self):
        with in_temp_dir():
            Path("attest.toml").write_text("")
            _, json_path, _ = scan_report("--tests", "versions,pqc", "--timeout", "2",
                                          "--sni", "", "--attest", "attest.toml")
            data = json.loads(json_path.read_text())
        o = options(data)
        self.assertEqual(o["tests"], ("versions,pqc", FROM_COMMAND_LINE))
        self.assertEqual(o["timeout"], ("2 s", FROM_COMMAND_LINE))
        self.assertEqual(o["sni"], ("none sent", FROM_COMMAND_LINE))
        self.assertEqual(o["attest"], ("attest.toml", FROM_COMMAND_LINE))
        self.assertEqual(o["workers"], ("4", FROM_DEFAULT))

    def test_the_console_summary_shows_what_is_not_default(self):
        with in_temp_dir():
            scanner = unittest.mock.Mock()
            scanner.scan.return_value = test_cli.ReferenceReportTests().result()
            out = io.StringIO()
            with contextlib.redirect_stdout(out), \
                    unittest.mock.patch("tlsscan.cli.Scanner", return_value=scanner):
                main(["https://example.test", "--no-color", "--tests", "certs", "--workers", "2"])
        line = options_block(out.getvalue())
        self.assertIn("tests certs (command line)", line)
        self.assertIn("workers 2 (command line)", line)
        self.assertNotIn("timeout", line)  # left at its default

    def test_a_recompute_keeps_the_earlier_settings_and_says_which_it_set(self):
        with in_temp_dir():
            Path("attest.toml").write_text("")
            _, json_path, _ = scan_report("--tests", "versions")
            run("--from", str(json_path), "--attest", "attest.toml", "--json", "r.json")
            o = options(json.loads(Path("r.json").read_text()))
        self.assertEqual(o["tests"], ("versions", FROM_COMMAND_LINE))     # the scan's
        self.assertEqual(o["attest"], ("attest.toml", RECOMPUTE_GIVEN))
        merged = recompute_settings([RunOption("attest", "a", FROM_COMMAND_LINE)],
                                    {"attest": RunOption("attest", "none", RECOMPUTE_DEFAULT),
                                     "with": RunOption("with", "none", RECOMPUTE_DEFAULT)})
        self.assertEqual([(m.name, m.value) for m in merged], [("attest", "none"),
                                                                ("with", "none")])

    def test_settings_from_an_edited_report_are_cleaned(self):
        with in_temp_dir():
            _, json_path, _ = scan_report()
            data = json.loads(json_path.read_text())
            data["options"] = [{"name": "tests", "value": "all\x1b[31m", "source": "x\x07"},
                               {"name": 3}, "junk"]
            json_path.write_text(json.dumps(data))
            run("--from", str(json_path), "--json", "r.json")
            text = Path("r.json").read_text()
        o = options(json.loads(text))
        self.assertEqual(o["tests"], ("all\\x1b[31m", "x\\x07"))
        self.assertEqual(len(json.loads(text)["options"]), 2)  # + the recompute's attest


if __name__ == "__main__":
    unittest.main()
