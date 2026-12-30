"""Where a run's reports go (tlsscan/output.py, shared with prodscan): default names never reused,
both reports unless one is named, at most one on stdout, and the console moving to
stderr when a report takes stdout."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from tlsscan.output import (DEFAULT, STDOUT, OutputError, Report, console, default_stem, finish,
                            plan_reports, write_reports)

T0 = datetime(2026, 12, 30, 10, 15, 2, tzinfo=UTC)


class InTempDir(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        here = os.getcwd()
        os.chdir(tmp.name)
        self.addCleanup(os.chdir, here)
        self.dir = Path(tmp.name)


class DefaultNameTests(unittest.TestCase):
    def test_names(self):
        self.assertEqual(default_stem("tlsscan", "apim.test-9443", T0),
                         "tlsscan-apim.test-9443-20261230T101502Z")
        self.assertEqual(default_stem("prodscan", "offline-wso2-is", T0),
                         "prodscan-offline-wso2-is-20261230T101502Z")

    def test_only_safe_characters(self):
        for host in ("../../etc", "a/b", "2001:db8::1", "a b\x1b"):
            with self.subTest(host):
                stem = default_stem("tlsscan", f"{host}-443", T0)
                self.assertRegex(stem, r"^[A-Za-z0-9._-]+$")
                self.assertNotIn("/", stem)


class PlanTests(InTempDir):
    stem = "prodscan-h-443-20261230T101502Z"

    def test_both_reports_unless_one_is_named(self):
        self.assertEqual(plan_reports(None, None, self.stem),
                         [Report("html", f"{self.stem}.html"), Report("json", f"{self.stem}.json")])
        self.assertEqual(plan_reports("r.html", None, self.stem), [Report("html", "r.html")])
        self.assertEqual(plan_reports(None, DEFAULT, self.stem),
                         [Report("json", f"{self.stem}.json")])
        self.assertEqual(plan_reports(DEFAULT, STDOUT, self.stem),
                         [Report("html", f"{self.stem}.html"), Report("json", STDOUT)])

    def test_a_default_name_is_never_reused(self):
        Path(f"{self.stem}.json").write_text("{}")
        with self.assertRaisesRegex(OutputError, "exists already: a default name is never reused"):
            plan_reports(None, None, self.stem)
        # A name given is overwritten
        self.assertEqual(plan_reports(None, f"{self.stem}.json", self.stem),
                         [Report("json", f"{self.stem}.json")])

    def test_refusals(self):
        Path("d").mkdir()
        for html, json, error in ((STDOUT, STDOUT, "only one report can go to stdout"),
                                  ("d", None, "d is a directory"),
                                  ("same", "same", "name the same file")):
            with self.subTest(error):
                with self.assertRaisesRegex(OutputError, error):
                    plan_reports(html, json, self.stem)

    def test_the_console_moves_to_stderr_with_a_report_on_stdout(self):
        self.assertIs(console([Report("html", "r.html")]), sys.stdout)
        self.assertIs(console([Report("html", "r.html"), Report("json", STDOUT)]), sys.stderr)


class WriteTests(InTempDir):
    def test_files_and_stdout(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            written = write_reports([Report("html", "sub/r.html"), Report("json", STDOUT)],
                                    {"html": lambda: "<p>", "json": lambda: "{}"})
        self.assertEqual(written, [str((self.dir / "sub/r.html").resolve())])
        self.assertEqual((self.dir / "sub/r.html").read_text(), "<p>")
        self.assertEqual(out.getvalue(), "{}\n")
        self.assertEqual([p.name for p in (self.dir / "sub").iterdir()], ["r.html"])  # no tmp

    def test_finish(self):
        out = io.StringIO()
        finish(out, "SUMMARY", ["/r.html", "/r.json"], 72.4, quiet=False)
        self.assertEqual(out.getvalue(),
                         "\nSUMMARY\n\nDone in 1 m 12 s.\nReport: /r.html\nReport: /r.json\n")
        out = io.StringIO()
        finish(out, "SUMMARY", [], 0.3, quiet=True)
        self.assertEqual(out.getvalue(), "SUMMARY\n\nDone in 0.3 s.\n")

    def test_a_file_that_cannot_be_written(self):
        Path("f").write_text("")
        with self.assertRaisesRegex(OutputError, "cannot write f/r.html"):
            write_reports([Report("html", "f/r.html")], {"html": lambda: ""})


@unittest.skipUnless(hasattr(os, "symlink") and hasattr(os, "fchmod"), "POSIX only")
class AtomicWriteTests(InTempDir):
    """In a directory another local user can write to, a planted link is never
    followed: the temporary file's name is random and it is created exclusively, and
    the rename replaces a link at the report's path, not its target."""

    def test_links_at_the_old_temporary_name_and_at_the_path_are_not_followed(self):
        from tlsscan.output import write_atomic
        victim = self.dir / "victim"
        victim.write_text("precious")
        # The name the temporary file used to have, easy to guess
        old_tmp = self.dir / f".r.html.{os.getpid()}.tmp"
        old_tmp.symlink_to(victim)
        # And the report's own path, between the check that it is free and the write
        (self.dir / "r.html").symlink_to(victim)
        write_atomic(self.dir / "r.html", "<p>report")
        self.assertEqual(victim.read_text(), "precious")
        self.assertFalse((self.dir / "r.html").is_symlink())
        self.assertEqual((self.dir / "r.html").read_text(), "<p>report")
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()),
                         sorted([".r.html." + str(os.getpid()) + ".tmp", "r.html", "victim"]))

    def test_permissions_follow_the_umask(self):
        from tlsscan.output import _UMASK, write_atomic
        write_atomic(self.dir / "r.json", "{}")
        self.assertEqual((self.dir / "r.json").stat().st_mode & 0o777, 0o666 & ~_UMASK)

    def test_no_temporary_file_is_left_when_the_rename_fails(self):
        from unittest import mock

        from tlsscan.output import write_atomic
        with mock.patch("os.replace", side_effect=OSError("no")), self.assertRaises(OSError):
            write_atomic(self.dir / "r.html", "x")
        self.assertEqual(list(self.dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
