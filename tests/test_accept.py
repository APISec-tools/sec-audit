import contextlib
import io
import json
import tempfile
import textwrap
import unittest
import unittest.mock
from datetime import date
from pathlib import Path

from tests.test_cli import ReferenceReportTests
from tests.workdir import in_temp_dir
from tests.test_findings import STRONG12, TLS13_SUITES, http_info, make
from tlsscan.accept import (
    Acceptance,
    AcceptanceError,
    apply_acceptances,
    load_acceptances,
)
from tlsscan.compare import compare
from tlsscan.constants import TLS12, TLS13
from tlsscan.findings import FINDING_IDS, Finding, Severity, evaluate, verdict
from tlsscan.report import render_html, render_summary, to_json

TODAY = date(2026, 12, 30)

GOOD = """
[findings.server-header]
severity = "orange"
by = "security officer"
date = 2026-12-29
expires = 2027-06-30
reason = "The load balancer strips the header for outside clients"
ticket = "SEC-142"
"""


def write(d: str, text: str) -> str:
    path = Path(d) / "accept.toml"
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return str(path)


def acceptance(fid="server-header", severity=Severity.COULD, expires=date(2027, 6, 30)):
    return Acceptance(fid, severity, "security officer", date(2026, 12, 29), expires,
                      "strips it", "SEC-142")


def scan():
    """A scan with a red server-header (version shown), and an orange pqc and cbc."""
    return make({TLS12, TLS13}, {TLS13: TLS13_SUITES, TLS12: STRONG12 + [0xC013]},
                groups={0x11EC: False, 0x001D: True},
                http=http_info(headers=[("Server", "nginx/1.25.3")]))


class LoadTests(unittest.TestCase):
    def test_a_valid_file(self):
        with tempfile.TemporaryDirectory() as d:
            acc = load_acceptances(write(d, GOOD), FINDING_IDS, today=TODAY)
        a = acc.entries["server-header"]
        self.assertEqual((a.severity, a.by, a.date, a.expires, a.ticket),
                         (Severity.COULD, "security officer", date(2026, 12, 29),
                          date(2027, 6, 30), "SEC-142"))
        self.assertEqual(acc.notes, [])

    def test_every_problem_is_listed_at_once(self):
        text = """
            target = "https://example.test"
            [findings.server-headr]
            severity = "orange"
            [findings.cbc]
            severity = "yellow"
            by = ""
            date = "2026-12-29"
            expires = 2027-06-30
            reason = "x"
            color = "red"
            [findings.pqc]
            severity = "orange"
            by = "me"
            date = 2026-12-29
            expires = 2028-01-30
            reason = "later"
            [findings.hsts]
            severity = "red"
            by = "me"
            date = 2026-12-29
            expires = 2026-12-01
            reason = "x"
        """
        with tempfile.TemporaryDirectory() as d, self.assertRaises(AcceptanceError) as cm:
            load_acceptances(write(d, text), FINDING_IDS, today=TODAY)
        msg = str(cm.exception)
        for part in ("unknown key 'target'",
                     "[findings.server-headr]: no such finding; did you mean server-header?",
                     "[findings.cbc]: unknown key 'color'",
                     "'severity' must be \"orange\" or \"red\"",
                     "'by' and 'reason' must not be empty",
                     "'date' must be a date, written without quotes",
                     "[findings.pqc]: 'expires' is more than a year after 'date'",
                     "[findings.hsts]: 'expires' is before 'date'"):
            self.assertIn(part, msg)

    def test_missing_keys_are_named(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(AcceptanceError) as cm:
            load_acceptances(write(d, "[findings.cbc]\nseverity = \"red\"\n"), FINDING_IDS)
        self.assertIn("needs by, date, expires, reason", str(cm.exception))

    def test_a_future_date_is_refused(self):
        """The one-year limit counts from 'date': a date in the future would keep an
        acceptance in force for as long as it likes (here until 2099)."""
        far = GOOD.replace("2026-12-29", "2099-01-01").replace("2027-06-30", "2099-12-31")
        with tempfile.TemporaryDirectory() as d, self.assertRaises(AcceptanceError) as cm:
            load_acceptances(write(d, far), FINDING_IDS, today=date(2026, 12, 30))
        self.assertIn("[findings.server-header]: 'date' is 2099-01-01, in the future "
                      "(today is 2026-12-30)", str(cm.exception))
        # A day ahead is a time zone, not a trick; two days ahead is refused
        with tempfile.TemporaryDirectory() as d:
            acc = load_acceptances(write(d, GOOD), FINDING_IDS, today=date(2026, 12, 28))
            self.assertIn("server-header", acc.entries)
            self.assertEqual(acc.notes, [])
            with self.assertRaises(AcceptanceError):
                load_acceptances(write(d, GOOD), FINDING_IDS, today=date(2026, 12, 27))

    def test_a_future_date_fails_the_cli_before_anything_is_sent(self):
        far = GOOD.replace("2026-12-29", "2099-01-01").replace("2027-06-30", "2099-12-31")
        from tlsscan.cli import EXIT_ERROR, main
        with tempfile.TemporaryDirectory() as d, in_temp_dir(), \
                unittest.mock.patch("tlsscan.cli.Scanner") as scanner:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["https://example.test", "--attest", write(d, far)])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("in the future", err.getvalue())
        scanner.assert_not_called()

    def test_unreadable_and_invalid_files(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(AcceptanceError):
                load_acceptances(Path(d) / "missing.toml", FINDING_IDS)
            with self.assertRaises(AcceptanceError):
                load_acceptances(write(d, "[findings\n"), FINDING_IDS)

    def test_text_from_the_file_is_cleaned(self):
        text = GOOD.replace("strips the header", "strips \\u001b[31mthe header")
        with tempfile.TemporaryDirectory() as d:
            acc = load_acceptances(write(d, text), FINDING_IDS, today=TODAY)
        self.assertNotIn("\x1b", acc.entries["server-header"].reason)
        self.assertIn("\\x1b", acc.entries["server-header"].reason)


class ApplyTests(unittest.TestCase):
    def test_what_an_acceptance_covers(self):
        orange, red = Severity.COULD, Severity.MUST
        cases = [  # (finding severity, accepted severity, expires, accepted?, note)
            (orange, orange, date(2027, 1, 1), True, ""),
            (orange, red, date(2027, 1, 1), True, ""),
            (red, orange, date(2027, 1, 1), False, "worse than the orange"),
            (orange, orange, TODAY, True, ""),                 # the last day still holds
            (orange, orange, date(2026, 12, 29), False, "expired on 2026-12-29"),
            (Severity.OK, orange, date(2027, 1, 1), False, "can be removed"),
        ]
        for sev, accepted, expires, covered, note in cases:
            f = Finding("server-header", sev, "t")
            apply_acceptances([f], {"server-header": acceptance(severity=accepted,
                                                                expires=expires)}, TODAY)
            self.assertEqual(f.accepted is not None, covered, (sev, accepted, expires))
            self.assertIn(note, f.acceptance_note)
            if not note:
                self.assertEqual(f.acceptance_note, "")

    def test_verdict_leaves_out_accepted_findings(self):
        findings = [Finding("cbc", Severity.MUST, "t"), Finding("pqc", Severity.COULD, "t")]
        self.assertEqual(verdict(findings), Severity.MUST)
        apply_acceptances(findings, {"cbc": acceptance("cbc", Severity.MUST)}, TODAY)
        self.assertEqual(verdict(findings), Severity.COULD)
        apply_acceptances(findings, {"cbc": acceptance("cbc", Severity.MUST),
                                     "pqc": acceptance("pqc")}, TODAY)
        self.assertEqual(verdict(findings), Severity.OK)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.r = scan()
        self.findings = evaluate(self.r)
        apply_acceptances(self.findings, {"server-header": acceptance(severity=Severity.MUST),
                                          "pqc": acceptance("pqc", expires=date(2026, 12, 1))},
                          TODAY)

    def test_json(self):
        j = to_json(self.r, self.findings)
        by_id = {f["id"]: f for f in j["findings"]}
        self.assertEqual(by_id["server-header"]["severity"], "red")  # the severity stays
        self.assertEqual(by_id["server-header"]["accepted"]["expires"], "2027-06-30")
        self.assertIsNone(by_id["cbc"]["accepted"])
        self.assertIn("expired", by_id["pqc"]["acceptance_note"])
        self.assertEqual(j["counts"]["accepted"], 1)
        self.assertEqual((j["counts"]["red"], j["counts"]["orange"]), (0, 2))  # cbc, pqc
        self.assertEqual(j["verdict"], "orange")
        json.dumps(j)

    def test_summary_shows_accepted_risks_apart(self):
        text = render_summary(self.r, self.findings, colour=False)
        self.assertIn("0 must change · 2 could change · 1 accepted", text)
        accepted = [line for line in text.splitlines() if line.startswith("  [accepted] ")]
        self.assertEqual(len(accepted), 1)
        self.assertIn("(server-header: red, accepted until 2027-06-30)", accepted[0])
        pqc = next(line for line in text.splitlines() if "(pqc)" in line)
        self.assertIn("not accepted any more", pqc)

    def test_html_shows_accepted_risks_apart(self):
        page = render_html(self.r, self.findings)
        self.assertIn("<h2 id='group-accepted' class='grey'><i class='mark grey' aria-hidden='true'>–</i>"
                      "Accepted risk <small>1</small></h2>", page)
        self.assertIn("href='#group-accepted'><i class='mark grey' aria-hidden='true'>–</i>1 accepted</a>",
                      page)
        self.assertIn("<b>Accepted risk:</b> accepted (red) by security officer", page)


class CompareAcceptanceTests(unittest.TestCase):
    def test_acceptances_that_began_and_ended(self):
        before = evaluate(scan())
        apply_acceptances(before, {"cbc": acceptance("cbc", Severity.MUST)}, TODAY)
        baseline = to_json(scan(), before)
        r = scan()
        now = evaluate(r)
        apply_acceptances(now, {"server-header": acceptance(severity=Severity.MUST),
                                "cbc": acceptance("cbc", Severity.MUST,
                                                  expires=date(2026, 12, 1))}, TODAY)
        cmp = compare(baseline, "base.json", r, now)
        self.assertEqual([c.id for c in cmp.accepted], ["server-header"])
        self.assertEqual([c.id for c in cmp.no_longer_accepted], ["cbc"])
        self.assertIn("expired on 2026-12-01", cmp.no_longer_accepted[0].note)
        self.assertEqual({c.id for c in cmp.unchanged}, {"cbc", "server-header", "pqc"})
        d = cmp.to_dict()
        self.assertEqual(d["no_longer_accepted"][0]["id"], "cbc")
        text = render_summary(r, now, colour=False, cmp=cmp)
        self.assertIn("acceptance ended", text)
        self.assertIn("accepted        ", text)

    def test_an_acceptance_removed_from_the_file(self):
        before = evaluate(scan())
        apply_acceptances(before, {"cbc": acceptance("cbc", Severity.MUST)}, TODAY)
        r = scan()
        cmp = compare(to_json(scan(), before), "base.json", r, evaluate(r))
        self.assertEqual([c.id for c in cmp.no_longer_accepted], ["cbc"])
        self.assertIn("no acceptance of it in this run", cmp.no_longer_accepted[0].note)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        from tlsscan.cli import main
        scanner = unittest.mock.Mock()
        scanner.scan.return_value = ReferenceReportTests().result()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), in_temp_dir(), \
                unittest.mock.patch("tlsscan.cli.Scanner", return_value=scanner) as cls:
            code = main(["https://example.test", "--no-color", *args])
        return code, out.getvalue(), err.getvalue(), cls

    def test_accepted_findings_do_not_count_toward_the_exit_code(self):
        # The reference result has two orange findings: pqc and mozilla-intermediate
        text = GOOD.replace("server-header", "pqc")
        with tempfile.TemporaryDirectory() as d:
            path = write(d, text)
            self.assertEqual(self.run_cli("--attest", path)[0], 1)
            both = text + text.replace("[findings.pqc]", "[findings.mozilla-intermediate]")
            Path(path).write_text(textwrap.dedent(both), encoding="utf-8")
            code, out, _, _ = self.run_cli("--attest", path)
        self.assertEqual(code, 0)
        self.assertIn("2 accepted", out)

    def test_an_unusable_file_stops_the_run_before_any_scan(self):
        with tempfile.TemporaryDirectory() as d:
            code, _, err, cls = self.run_cli("--attest", write(d, "[findings.nope]\n"))
        self.assertEqual(code, 3)
        self.assertIn("tlsscan: --attest:", err)
        cls.assert_not_called()


if __name__ == "__main__":
    unittest.main()
