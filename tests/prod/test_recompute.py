"""prodscan --from: the completion report recomputed from an earlier --json report,
with a new attestation file, and nothing sent (Run fails if the scanner or the
prober is used)."""

import json
import unittest
from pathlib import Path

from prodscan.cli import EXIT_ERROR, EXIT_MUST, EXIT_OK
from tests.prod.test_prod_cli import (
    SECRET,
    WITH_SECRETS,
    Files,
    Run,
    acceptances,
    probes,
    scan_result,
)


def statuses(data: dict) -> dict:
    return {c["id"]: c["status"] for c in data["prod_setup"]["checks"]}


class RecomputeTests(unittest.TestCase):
    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)
        self.config = self.files.write("deployment.toml", WITH_SECRETS)
        self.before = str(self.files.dir / "prodscan-h.test-9443-20261230T120000Z.json")
        self.html = Path(self.before).with_suffix(".html")
        for fmt, path in (("--json", self.before), ("--html", str(self.html))):
            code, _, err = Run("https://h.test:9443", "--product", "wso2-apim", "--config",
                               self.config, "--outside", fmt, path, result=scan_result(),
                               prod=probes(outside=True))()
            self.assertEqual(code, EXIT_MUST, err)
        self.data = json.loads(Path(self.before).read_text())
        self.bad = [f["id"] for f in self.data["findings"] if f["severity"] != "green"]

    def recompute(self, *extra):
        self.run = Run("--from", self.before, "--no-color", *extra)
        return self.run()

    def test_without_a_new_attest_file_nothing_changes(self):
        code, out, err = self.recompute("--json")
        self.assertEqual(code, EXIT_MUST, err)
        data = json.loads(out)
        self.assertEqual(statuses(data), statuses(self.data))
        self.assertEqual(data["prod_setup"]["summary"], self.data["prod_setup"]["summary"])
        self.assertEqual({f["id"]: f["severity"] for f in data["findings"]},
                         {f["id"]: f["severity"] for f in self.data["findings"]})
        self.assertTrue(data["prod_setup"]["outside"])  # from the earlier report
        self.assertIsNone(data["prod_setup"]["probes"])
        self.assertEqual(data["started"], self.data["started"])
        self.assertEqual(data["recomputed"]["from"], self.before)
        self.assertEqual(data["recomputed"]["html"], str(self.html.resolve()))
        self.assertEqual(data["target"]["product"]["id"], "wso2-apim")

    def test_an_attest_file_changes_the_verdict_and_the_completion(self):
        path = self.files.write("attest.toml", acceptances(self.bad))
        code, out, err = self.recompute("--attest", path)
        self.assertEqual(code, EXIT_OK, err)
        data = json.loads(self.run.reports["json"])
        self.assertEqual(data["verdict"], "green")
        self.assertEqual(statuses(data)["admin-credentials"], "accepted-risk")
        self.assertGreater(data["prod_setup"]["summary"]["total"]["accepted-risk"], 0)
        self.assertEqual(sorted(p.name.split("-2")[0] for p in self.run.written),
                         ["prodscan-recomputed-h.test-9443"] * 2)
        flat = " ".join(out.split())
        self.assertIn("recomputing", out.splitlines()[0])
        self.assertIn("no test was run and nothing was sent", flat)
        self.assertIn("attest.toml (", out)

    def test_the_page_says_it_first_and_links_to_the_earlier_report(self):
        self.recompute()
        page = self.run.reports["html"]
        self.assertLess(page.index("Not a live test."), page.index("id='prod-summary'"))
        self.assertIn(f"href='{self.html.resolve().as_uri()}'", page)
        self.assertNotIn("Internal ports", page.split("id='details'")[1])
        self.assertIn("<a href='#details'>Earlier report</a>", page)
        self.assertIn("<footer>Recomputed by prodscan from an earlier report", page)

    def test_the_earlier_notes_are_kept_and_no_value_leaks(self):
        code, out, err = self.recompute("--json")
        data = json.loads(out)
        notes = data["prod_setup"]["earlier_notes"]
        self.assertTrue(any(n.startswith("configuration reviewed: ") for n in notes), notes)
        for text in (out, err, *self.run.reports.values()):
            self.assertNotIn(SECRET, text)
        # And again, from the recomputed report: the notes carry over once
        again = self.files.write("again.json", out)
        _, out2, _ = Run("--from", again, "--json")()
        self.assertEqual(json.loads(out2)["prod_setup"]["earlier_notes"], notes)

    def test_an_offline_review_is_recomputed_offline(self):
        offline = str(self.files.dir / "offline.json")
        Run("--product", "wso2-apim", "--config", self.config, "--json", offline)()
        run = Run("--from", offline)
        code, _, err = run()
        self.assertEqual(code, EXIT_MUST, err)
        self.assertEqual({p.name.split("-2")[0] for p in run.written},
                         {"prodscan-recomputed-offline-wso2-apim"})
        self.assertIn("<title>Production setup report: offline review</title>", run.reports["html"])

    def test_what_does_not_go_with_it_is_refused(self):
        for extra in (["https://h.test"], ["--outside"], ["--config", self.config],
                      ["--compare", self.before], ["--tests", "pqc"], ["--port-offset", "1"],
                      ["--try-default-credentials"], ["--timeout", "1"],
                      ["--product", "wso2-is"], ["--inventory", "fleet.toml"]):
            with self.subTest(extra):
                try:
                    code = self.recompute(*extra)[0]
                    self.assertEqual(self.run.written, [])
                except SystemExit as e:  # a usage error, before anything is read
                    code = e.code
                self.assertEqual(code, EXIT_ERROR)

    def test_a_tlsscan_report_is_refused(self):
        data = dict(self.data, tool={"name": "tlsscan", "version": "0.1.0"})
        path = self.files.write("tls.json", json.dumps(data))
        code, _, err = Run("--from", path)()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("it is a report of tlsscan, not of prodscan", err)


if __name__ == "__main__":
    unittest.main()
