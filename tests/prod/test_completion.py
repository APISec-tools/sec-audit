"""The production-setup completion report (tlsscan/completion.py): attestations,
evidence from scans and earlier reports, and the status of each check."""

import re
import tempfile
import textwrap
import tomllib
import unittest
from datetime import date
from pathlib import Path

from prodscan.completion import (
    ATTESTED,
    FAILED,
    NOT_APPLICABLE,
    NOT_APPLICABLE_SETUP,
    RISK_ACCEPTED,
    SECTION_HOW,
    THIS_SCAN,
    TO_DO,
    VERIFIED,
    VERIFIED_ATTESTED,
    Attestation,
    AttestationError,
    Attestations,
    Evidence,
    EvidenceError,
    attestation_template,
    check_status,
    completion,
    evidence_from_report,
    evidence_from_scan,
    how_to_evaluate,
    how_to_measure,
    load_attestations,
)
from prodscan.compare import compare_checks, finding_changes
from prodscan.kb import BUILTIN_DIR, ProdCheck, ProdKB, Product
from tlsscan.accept import Acceptance
from tlsscan.compare import Change, Comparison
from tlsscan.findings import Finding, NotApplicable, Severity
from tlsscan.kb import Component
from tlsscan.kb import Product as TlsProduct

TODAY = date(2026, 12, 26)
SRC = "https://example.test/guidelines"


def check(cid, section="runtime", verified_by=(), manual="", applies_if="", component=None,
          vm="", k8s=""):
    return ProdCheck(cid, section, f"Title of {cid}", SRC, "p", tuple(verified_by), component,
                     manual, vm, k8s, applies_if)


CHECKS = [
    check("auto", verified_by=["hsts"]),
    check("mixed", verified_by=["dh-params"], manual="Check the JVM flag."),
    check("manual", section="os", manual="Check the OS user."),
    check("optional", section="network", manual="Check failover.", applies_if="one node only"),
    check("gateway", verified_by=["cbc"], component="gateway"),
    check("userstore", verified_by=["prod-userstore-read-only"],
          manual="Check the secondary user stores.", applies_if="LDAP is used"),
    check("outside", section="network", verified_by=["prod-admin-exposed"]),
    check("wsdl", verified_by=["prod-wsdl-secret"], manual="Is SOAP used?", applies_if="no SOAP"),
]
PRODUCT = Product("p", "Product P", Path("p.toml"), reviewed="2026-12-01",
                  tls=TlsProduct("p", "Product P", Path("p.toml"),
                                 components=[Component("gateway", "API Gateway", (8243,))]))


def ev(findings=None, component=None, sections=("versions", "ciphers", "http", "certs"),
       outside=False, label="this scan"):
    # A label other than "this scan" stands for an earlier report (--with)
    return Evidence(label, component, dict(findings or {}), set(sections), outside,
                    scanned=label == "this scan")


def done(cid, by="ops", when=date(2026, 12, 20), status="done", note=""):
    return Attestation(cid, status, by, when, note)


class StatusTests(unittest.TestCase):
    def status(self, cid, evidence, att=None):
        c = next(c for c in CHECKS if c.id == cid)
        return check_status(c, evidence, att)

    def test_measured_only(self):
        s = self.status("auto", [ev({"hsts": Severity.OK})])
        self.assertEqual((s.status, s.reason), (VERIFIED, "measured green (this scan)"))
        s = self.status("auto", [ev({"hsts": Severity.COULD})])
        self.assertEqual((s.status, s.reason), (FAILED, "hsts is orange (this scan)"))
        s = self.status("auto", [ev(sections=["versions"])])
        self.assertEqual((s.status, s.reason), (TO_DO, "not measured: rerun with --tests http"))

    def test_measurement_beats_attestation(self):
        s = self.status("mixed", [ev({"dh-params": Severity.MUST})], done("mixed"))
        self.assertEqual(s.status, FAILED)
        self.assertIn("attested done by ops on 2026-12-20, but dh-params is red", s.conflict)

    def test_measured_and_manual(self):
        green = [ev({"dh-params": Severity.OK})]
        self.assertEqual(self.status("mixed", green, done("mixed")).status, VERIFIED_ATTESTED)
        s = self.status("mixed", green)
        self.assertEqual((s.status, s.reason), (TO_DO, "measured green; the manual part is "
                                                       "not attested yet (--attest-template)"))
        s = self.status("mixed", green, done("mixed", status="not-done", by="", when=None))
        self.assertEqual(s.reason, "measured green; the manual part is attested not done")
        # Attested, but the automated part was not measured: still to do
        s = self.status("mixed", [ev(sections=[])], done("mixed"))
        self.assertEqual((s.status, s.reason), (TO_DO, "not measured: rerun with --tests ciphers"))

    def test_manual_only(self):
        self.assertEqual(self.status("manual", [ev()], done("manual")).status, ATTESTED)
        self.assertEqual(self.status("manual", [ev()]).status, TO_DO)
        s = self.status("optional", [ev()], done("optional", status="not-applicable"))
        self.assertEqual((s.status, s.reason), (NOT_APPLICABLE, "attested by ops on 2026-12-20"))

    def test_a_scan_never_decides_that_a_check_does_not_apply(self):
        """The configuration shows only part of the setup (the primary user store, not
        the secondary ones): a green measurement leaves the rest to do, and only the
        user can say that the check does not apply. A measurement still beats it."""
        green = [ev({"prod-userstore-read-only": Severity.OK}, sections=["config"])]
        s = self.status("userstore", green)
        self.assertEqual((s.status, s.reason),
                         (TO_DO, "measured green; the manual part is not attested yet "
                                 "(--attest-template)"))
        na = done("userstore", status="not-applicable")
        s = self.status("userstore", green, na)
        self.assertEqual((s.status, s.reason), (NOT_APPLICABLE, "attested by ops on 2026-12-20"))
        orange = [ev({"prod-userstore-read-only": Severity.COULD}, sections=["config"])]
        self.assertEqual(self.status("userstore", orange, na).status, FAILED)

    def test_measured_not_applicable_is_kept_apart_from_attested(self):
        """A scan that found nothing to judge (TLS 1.2 off: no CBC suite in it) makes
        a check not applicable on this setup: measured, never green, never to do, and
        beating an attestation. A manual part still needs its answer."""
        na = ev({"tls12": Severity.OK})
        na.not_applicable = {"dh-params": "No DHE suite is accepted.",
                             "cbc": "TLS 1.2 is off."}
        only = check("only", verified_by=["cbc"])
        s = check_status(only, [na], None)
        self.assertEqual((s.status, s.reason), (NOT_APPLICABLE_SETUP,
                         "not applicable on this setup: cbc (this scan): TLS 1.2 is off."))
        self.assertEqual(check_status(only, [na], done("only", status="not-applicable")).status,
                         NOT_APPLICABLE_SETUP)
        self.assertEqual(s.measured[0].not_applicable, "TLS 1.2 is off.")
        self.assertIsNone(s.measured[0].severity)
        # Some green, the rest not applicable: verified, and the reason says so
        s = check_status(check("both", verified_by=["tls12", "cbc"]), [na], None)
        self.assertEqual(s.status, VERIFIED)
        self.assertEqual(s.reason, "measured green (this scan); not applicable on this "
                                   "setup: cbc (this scan): TLS 1.2 is off.")
        # A manual part: to do until attested, then attested (nothing was verified)
        s = self.status("mixed", [na])
        self.assertEqual((s.status, s.reason), (TO_DO,
                         "not applicable on this setup: dh-params (this scan): No DHE suite "
                         "is accepted.; the manual part is not attested yet (--attest-template)"))
        self.assertEqual(self.status("mixed", [na], done("mixed")).status, ATTESTED)
        # A red finding of another scan still fails it; one not measured stays to do
        bad = ev({"cbc": Severity.MUST}, label="gw.json")
        self.assertEqual(check_status(only, [na, bad], None).status, FAILED)
        s = check_status(check("two", verified_by=["cbc", "hsts"]), [ev(sections=["ciphers"]), na],
                         None)
        self.assertEqual(s.status, TO_DO)
        self.assertIn("not applicable on this setup: cbc", s.reason)
        # Counted apart, and not in the total
        c = completion(PRODUCT, [only, check("optional", applies_if="x", manual="m")], [SRC],
                       [na], Attestations("a.toml", {"optional": done(
                           "optional", status="not-applicable")}))
        t = c.summary()["total"]
        self.assertEqual((t[NOT_APPLICABLE_SETUP], t[NOT_APPLICABLE], t["total"]), (1, 1, 0))

    def test_component_checks_need_that_component(self):
        mgmt = ev({"cbc": Severity.MUST}, component="management")
        s = check_status(CHECKS[4], [mgmt], None)
        self.assertEqual(s.status, TO_DO)  # a red cbc on another component says nothing
        self.assertIn("needs a scan of the gateway component", s.reason)
        gateway = ev({"cbc": Severity.OK}, component="gateway", label="gw.json (2026-12-20)")
        s = check_status(CHECKS[4], [mgmt, gateway], None)
        self.assertEqual((s.status, s.reason), (VERIFIED, "measured green (gw.json (2026-12-20))"))

    def test_worst_across_scans(self):
        a = ev({"hsts": Severity.OK})
        b = ev({"hsts": Severity.MUST}, component="gateway", label="gw.json")
        s = self.status("auto", [a, b])
        self.assertEqual((s.status, s.measured[0].source), (FAILED, "gw.json"))

    def test_rerun_advice_depends_on_what_ran(self):
        s = self.status("outside", [ev(sections=["prodsetup"])])
        self.assertEqual(s.reason, "not measured: rerun from a host outside the DMZ, with "
                                   "--outside")
        s = self.status("outside", [ev(sections=["prodsetup"], outside=True)])
        self.assertEqual(s.reason, "the scan ran but reached no verdict on prod-admin-exposed")
        s = self.status("wsdl", [ev(sections=["config"])])
        self.assertEqual(s.reason, "the scan ran but reached no verdict on prod-wsdl-secret; "
                                   "the manual part is not attested yet (--attest-template)")
        self.assertEqual(how_to_evaluate("prod-default-credentials"),
                         "with a scan of the product's https:// port (the probes) and "
                         "--try-default-credentials or with --config deployment.toml (a copy "
                         "of the file)")
        self.assertEqual(how_to_evaluate("prod-default-credentials", {"prodsetup", "config"}),
                         "with --try-default-credentials")
        self.assertEqual(how_to_evaluate("cert-key"), "with --tests certs")
        # One --tests option for all the findings, with the fewest tests: ciphers runs
        # the versions section too, so it covers legacy-protocols as well
        strong = ["legacy-protocols", "tls12", "insecure-ciphers", "3des", "forward-secrecy",
                  "cbc", "mozilla-intermediate"]
        self.assertEqual(how_to_measure(strong, {"certs", "prodsetup", "config"}),
                         ["with --tests ciphers"])
        self.assertEqual(how_to_measure(["legacy-protocols"]), ["with --tests versions"])
        self.assertEqual(how_to_measure(["cbc", "pqc", "hsts", "cert-key"], {"certs"}),
                         ["with --tests ciphers,pqc,http"])
        self.assertEqual(how_to_measure(["cbc", "prod-admin-exposed"], {"prodsetup"}),
                         ["with --tests ciphers", "from a host outside the DMZ, with --outside"])
        self.assertEqual(how_to_measure(["cbc"], {"versions", "ciphers"}), [])
        self.assertIsNone(how_to_evaluate("cert-key", {"certs"}))

    def test_section_advice_names_real_tests(self):
        from tlsscan.cli import TESTS
        for section, how in SECTION_HOW.items():
            if section in ("prodsetup", "config"):
                continue  # their options come with the command line of the next step
            test = how.removeprefix("with --tests ")
            self.assertIn(section, TESTS[test], how)


class SummaryTests(unittest.TestCase):
    def test_counts_per_section_without_not_applicable(self):
        evidence = [ev({"hsts": Severity.OK, "dh-params": Severity.COULD,
                        "prod-userstore-read-only": Severity.OK},
                       sections=["versions", "ciphers", "http", "certs", "config"])]
        att = Attestations("a.toml", {"manual": done("manual"),
                                      "optional": done("optional", status="not-applicable"),
                                      "userstore": done("userstore", status="not-applicable")},
                           ["a note"])
        c = completion(PRODUCT, CHECKS, [SRC], evidence, att)
        statuses = {x.check.id: x.status for x in c.checks}
        self.assertEqual(statuses, {"auto": VERIFIED, "mixed": FAILED, "manual": ATTESTED,
                                    "optional": NOT_APPLICABLE, "gateway": TO_DO,
                                    "userstore": NOT_APPLICABLE, "outside": TO_DO,
                                    "wsdl": TO_DO})
        s = c.summary()
        self.assertEqual((s["runtime"]["done"], s["runtime"]["failed"], s["runtime"]["to-do"],
                          s["runtime"]["not-applicable"], s["runtime"]["total"]), (1, 1, 2, 1, 4))
        self.assertEqual((s["os"]["attested"], s["os"]["total"]), (1, 1))
        self.assertEqual((s["network"]["not-applicable"], s["network"]["total"]), (1, 1))
        self.assertEqual((s["total"]["done"], s["total"]["total"]), (2, 6))
        # Done, by evidence: one measured by a scan, one on someone's word only; the
        # status counts stay as they are
        self.assertEqual((s["total"]["measured"], s["total"]["attested"],
                          s["total"]["verified"]), (1, 1, 1))
        self.assertEqual(c.notes, ["a note"])
        self.assertIn("8243", next(x for x in c.checks if x.check.id == "gateway").reason)


class AttestationFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def load(self, text, **kw):
        path = self.dir / "attest.toml"
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        return load_attestations(path, CHECKS, "p", today=TODAY, **kw)

    def test_valid_file(self):
        a = self.load("""
            product = "p"
            [checks.manual]
            status = "done"
            by = "ops \\u001b team"
            date = 2026-12-20
            note = "%s"
            [checks.optional]
            status = "not-applicable"
            by = "arch"
            date = 2026-11-01
            [checks.mixed]
            status = "not-done"
            """ % ("x" * 600))
        self.assertEqual(set(a.entries), {"manual", "optional", "mixed"})
        m = a.entries["manual"]
        self.assertEqual((m.status, m.by, m.date), ("done", "ops \\x1b team", date(2026, 12, 20)))
        self.assertEqual(m.note, "x" * 500 + "…")  # cut, and the cut marked
        self.assertEqual(a.notes, [])

    def test_every_problem_is_listed_at_once(self):
        with self.assertRaises(AttestationError) as cm:
            self.load("""
                product = "q"
                extra = 1
                [checks.manul]
                status = "done"
                [checks.manual]
                status = "finished"
                [checks.mixed]
                status = "done"
                by = "ops"
                [checks.auto]
                status = "not-applicable"
                by = "ops"
                date = 2026-12-20
                [checks.optional]
                status = "done"
                by = "ops"
                date = "2026-12-20"
                color = "x"
                """)
        msg = str(cm.exception)
        for expected in ("unknown key 'extra'",
                         "the file is for product 'q', this report is for 'p'",
                         "[checks.manul]: no such check for p; did you mean manual?",
                         "[checks.manual]: 'status' must be one of done, not-applicable, not-done",
                         "[checks.mixed]: a check attested done needs 'by' (who checked) and "
                         "'date' (when)",
                         "[checks.auto]: this check applies to every deployment",
                         "[checks.optional]: unknown key 'color'",
                         "[checks.optional]: 'date' must be a date, written without quotes"):
            self.assertIn(expected, msg)

    def test_measured_checks_cannot_be_attested(self):
        a = self.load("""
            [checks.auto]
            status = "done"
            by = "ops"
            date = 2026-12-20
            [checks.userstore]
            status = "not-applicable"
            by = "ops"
            date = 2026-12-20
            """)
        self.assertEqual(set(a.entries), {"userstore"})  # n/a is a decision, not a measure
        self.assertEqual(a.notes, ["[checks.auto] ignored: this check is measured, not attested"])

    def test_old_dates(self):
        a = self.load("""
            [checks.manual]
            status = "done"
            by = "ops"
            date = 2026-01-01
            """, max_age_days=90)
        self.assertEqual(a.notes, [
            "[checks.manual]: attested 359 days ago, more than 90: check it again"])

    def test_future_dates_are_refused(self):
        """In every table of the file: an acceptance's year counts from its date, and an
        answer dated ahead would never grow old enough to be checked again."""
        with self.assertRaises(AttestationError) as cm:
            self.load("""
                [checks.manual]
                status = "done"
                by = "ops"
                date = 2027-01-01
                [checks.optional]
                status = "accepted-risk"
                by = "ops"
                date = 2099-01-01
                expires = 2099-12-31
                reason = "later"
                [findings.hsts]
                severity = "red"
                by = "dev"
                date = 2099-01-01
                expires = 2099-12-31
                reason = "silence it"
                """)
        msg = str(cm.exception)
        for where in ("[checks.manual]", "[checks.optional]", "[findings.hsts]"):
            self.assertRegex(msg, re.escape(where) + r": 'date' is \d{4}-\d\d-\d\d, in the future")
        a = self.load("""
            [checks.manual]
            status = "done"
            by = "ops"
            date = 2026-12-27
            """)   # a day ahead: another time zone
        self.assertIn("manual", a.entries)

    def test_unreadable_files(self):
        with self.assertRaises(AttestationError) as cm:
            load_attestations(self.dir / "missing.toml", CHECKS, "p")
        self.assertIn("cannot read", str(cm.exception))
        with self.assertRaises(AttestationError) as cm:
            self.load("[checks.manual\n")
        self.assertIn("not valid TOML", str(cm.exception))


class TemplateTests(unittest.TestCase):
    def test_template_round_trip_for_builtin_products(self):
        kb = ProdKB.load(dirs=[BUILTIN_DIR])
        for pid in ("wso2-apim", "wso2-is"):
            with self.subTest(pid):
                checks = kb.prod_checks(pid)
                text = attestation_template(kb.products[pid], checks, TODAY)
                doc = tomllib.loads(text)
                manual = {c.id for c in checks if c.manual}
                self.assertEqual(set(doc["checks"]), manual)
                with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
                    f.write(text)
                try:
                    a = load_attestations(f.name, checks, pid, today=TODAY)
                finally:
                    Path(f.name).unlink()
                self.assertEqual(set(a.entries), manual)
                self.assertTrue(all(e.status == "not-done" for e in a.entries.values()))
                self.assertEqual(a.notes, [])

    def test_template_comments_and_quoted_ids(self):
        checks = [check("a.b", manual="Line one.\nLine two.", vm="cmd", k8s="kubectl x",
                        applies_if="X is used", verified_by=["hsts"])]
        text = attestation_template(PRODUCT, checks, TODAY)
        self.assertIn('[checks."a.b"]', text)
        self.assertIn("# Check: Line one.\n# Line two.\n", text)
        self.assertIn('# Applies only if X is used; otherwise set status to "not-applicable".', text)
        self.assertIn("# prodscan also measures part of it: hsts.", text)
        self.assertEqual(set(tomllib.loads(text)["checks"]), {"a.b"})


class EvidenceTests(unittest.TestCase):
    REPORT = {
        "target": {"host": "apim.example.com", "port": 8243,
                   "product": {"id": "p", "components": ["gateway"]}},
        "started": "2026-12-20T10:00:00+00:00",
        "sections": ["ciphers", "versions"],
        "findings": [{"id": "cbc", "severity": "orange"}, {"id": "tls13", "severity": "green"},
                     {"id": "x", "severity": "purple"}, "junk"],
        "prod_setup": {"outside": True},
    }

    def test_from_report(self):
        e = evidence_from_report(self.REPORT, "/r/gw.json", "apim.example.com", "p")
        self.assertEqual(e.label, "gw.json (2026-12-20)")
        self.assertEqual(e.component, "gateway")
        self.assertEqual(e.findings, {"cbc": Severity.COULD, "tls13": Severity.OK})
        self.assertEqual(e.sections, {"ciphers", "versions"})
        self.assertTrue(e.outside)

    def test_other_host_or_product_refused(self):
        with self.assertRaises(EvidenceError) as cm:
            evidence_from_report(self.REPORT, "gw.json", "other.example.com", "p")
        self.assertIn("for apim.example.com, not other.example.com", str(cm.exception))
        with self.assertRaises(EvidenceError) as cm:
            evidence_from_report(self.REPORT, "gw.json", "apim.example.com", "q")
        self.assertIn("rerun it with --product q", str(cm.exception))

    def test_report_text_is_cleaned(self):
        """A --with report may have been edited by hand: none of its text reaches an
        error or a label with a control character in it."""
        bad = {**self.REPORT, "started": "\x1b[2J\x1b[H2026"}
        e = evidence_from_report(bad, "/r/g\x1bw.json", "apim.example.com", "p")
        self.assertEqual(e.label, "g\\x1bw.json (\\x1b[2J\\x1b[H202)")
        for target in ({"host": "evil\x1b[2J", "product": {"id": "p"}},
                       {"host": "apim.example.com", "product": {"id": "q\x9b31m"}}):
            with self.subTest(target=target), self.assertRaises(EvidenceError) as cm:
                evidence_from_report({**self.REPORT, "target": target}, "g\x07.json",
                                     "apim.example.com", "p")
            self.assertTrue(str(cm.exception).isprintable(), str(cm.exception))

    def test_from_scan(self):
        e = evidence_from_scan([Finding("hsts", Severity.OK, "t")], None, ["http"],
                               outside=True,
                               not_applicable=[NotApplicable("cbc", "t", "TLS 1.2 is off."),
                                               NotApplicable("hsts", "t", "never both")])
        self.assertEqual((e.findings, e.sections, e.outside),
                         ({"hsts": Severity.OK}, {"http"}, True))
        self.assertEqual(e.not_applicable, {"cbc": "TLS 1.2 is off."})

    def test_not_applicable_from_a_report_is_cleaned(self):
        data = {**self.REPORT, "not_applicable": [
            {"id": "dh-params", "title": "t", "detail": "No DHE\x1b[2J"},
            {"id": "cbc", "detail": "a finding as well: ignored"}, "junk", {"detail": "x"}]}
        e = evidence_from_report(data, "gw.json", "apim.example.com", "p")
        self.assertEqual(e.not_applicable, {"dh-params": "No DHE\\x1b[2J"})
        # Reports from before the field: none
        self.assertEqual(evidence_from_report(self.REPORT, "gw.json", "apim.example.com",
                                              "p").not_applicable, {})



class CheckChangeTests(unittest.TestCase):
    """compare_checks: a check failed only through new checks of the comparison is
    new evidence, not a regression."""

    BASELINE = {"prod_setup": {"product": "p", "checks": [{"id": "auto", "status": "verified"}]}}

    def kind(self, evidence, new_checks=frozenset({"hsts"}), worse=frozenset()):
        comp = completion(PRODUCT, [check("auto", verified_by=["hsts"])], [SRC], evidence)
        [ch] = compare_checks(self.BASELINE, comp, [], set(new_checks), set(worse))
        self.assertEqual((ch.before, ch.after), ("verified", "failed"))
        return ch.kind

    @staticmethod
    def evidence(severity, label=THIS_SCAN):
        return Evidence(label, None, {"hsts": severity}, scanned=label == THIS_SCAN)

    def test_failed_through_a_new_check_is_new_evidence(self):
        self.assertEqual(self.kind([self.evidence(Severity.MUST)]), "new-evidence")
        # an earlier report that has it green does not change that
        self.assertEqual(self.kind([self.evidence(Severity.MUST),
                                    self.evidence(Severity.OK, "gw.json")]), "new-evidence")

    def test_failed_through_a_worse_finding_regressed(self):
        self.assertEqual(self.kind([self.evidence(Severity.MUST)], worse={"hsts"}), "regress")
        self.assertEqual(self.kind([self.evidence(Severity.MUST)], new_checks=()), "regress")

    def test_failed_in_a_report_passed_with_with_regressed(self):
        """That report was not compared: even at the same severity as this scan's."""
        for first in (THIS_SCAN, "gw.json"):
            with self.subTest(first=first):
                ev = [self.evidence(Severity.MUST, first),
                      self.evidence(Severity.MUST, "gw.json" if first == THIS_SCAN
                                    else THIS_SCAN)]
                self.assertEqual(self.kind(ev), "regress")

    def test_measured_through_another_report_in_the_baseline_regressed(self):
        """The baseline verified it with a --with report, which the comparison of the
        findings did not see: failing now is a regression."""
        comp = completion(PRODUCT, [check("auto", verified_by=["hsts"])], [SRC],
                          [self.evidence(Severity.MUST)])
        for source, kind in (("gw.json (2026-12-20)", "regress"), (THIS_SCAN, "new-evidence"),
                             (None, "new-evidence")):
            with self.subTest(source=source):
                row = {"id": "auto", "status": "verified",
                       "verified_by": [{"id": "hsts", "severity": "green", "from": source}]}
                baseline = {"prod_setup": {"product": "p", "checks": [row]}}
                [ch] = compare_checks(baseline, comp, [], {"hsts"}, set())
                self.assertEqual(ch.kind, kind)
        # A hand-edited baseline of another shape counts as nothing measured
        baseline = {"prod_setup": {"product": "p", "checks": [
            {"id": "auto", "status": "verified", "verified_by": "gw.json"}]}}
        [ch] = compare_checks(baseline, comp, [], {"hsts"}, set())
        self.assertEqual(ch.kind, "new-evidence")

    def test_a_system_unites_its_targets_comparisons(self):
        def cmp(new=(), worse=()):
            c = Comparison("b.json", None)
            c.new_checks = [Change(fid, fid, None, "red") for fid in new]
            c.worse = [Change(fid, fid, "green", "red") for fid in worse]
            return c
        new, worse = finding_changes([cmp(new=["hsts"]), cmp(worse=["hsts", "cbc"])])
        self.assertEqual((new, worse), ({"hsts"}, {"hsts", "cbc"}))
        self.assertEqual(self.kind([self.evidence(Severity.MUST)], new, worse), "regress")


if __name__ == "__main__":
    unittest.main()


class AcceptedRiskTests(unittest.TestCase):
    """Accepted risks in the attestation file: [findings.<id>] for a red or orange
    finding, status = "accepted-risk" for what a check still has to do."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def load(self, text):
        path = Path(self.tmp.name) / "attest.toml"
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        return load_attestations(path, CHECKS, "p", today=TODAY)

    @staticmethod
    def accepted(fid="hsts", severity=Severity.COULD, expires=date(2027, 6, 30)):
        return {fid: Acceptance(fid, severity, "ciso", date(2026, 12, 20), expires, "why")}

    @staticmethod
    def risk(cid, expires=date(2027, 6, 30)):
        return Attestation(cid, "accepted-risk", "ops lead", date(2026, 12, 20), "",
                           expires, "log shipping instead", "SEC-9")

    def status(self, cid, evidence, att=None, accepted=None):
        c = next(c for c in CHECKS if c.id == cid)
        return check_status(c, evidence, att, accepted=accepted, today=TODAY)

    def test_the_file(self):
        a = self.load("""
            [findings.hsts]
            severity = "orange"
            by = "ciso"
            date = 2026-12-20
            expires = 2027-06-30
            reason = "HSTS is set by the load balancer"
            [findings.prod-plain-http]
            severity = "red"
            by = "ciso"
            date = 2026-12-20
            expires = 2027-01-31
            reason = "firewalled"
            [checks.manual]
            status = "accepted-risk"
            by = "ops lead"
            date = 2026-12-20
            expires = 2027-06-30
            reason = "log shipping instead"
            ticket = "SEC-9"
            [checks.auto]
            status = "accepted-risk"
            by = "ops lead"
            date = 2026-12-20
            expires = 2027-06-30
            reason = "measured elsewhere"
            """)
        self.assertEqual(set(a.findings), {"hsts", "prod-plain-http"})
        m = a.entries["manual"]
        self.assertEqual((m.status, m.expires, m.reason, m.ticket),
                         ("accepted-risk", date(2027, 6, 30), "log shipping instead", "SEC-9"))
        self.assertIn("auto", a.entries)  # an accepted risk of a measured check is kept
        self.assertEqual(a.notes, [])
        self.assertEqual(a.today, TODAY)

    def test_problems(self):
        with self.assertRaises(AttestationError) as cm:
            self.load("""
                [findings.no-such]
                severity = "red"
                [checks.manual]
                status = "accepted-risk"
                by = "ops"
                date = 2026-12-20
                [checks.optional]
                status = "done"
                by = "ops"
                date = 2026-12-20
                expires = 2027-01-01
                [checks.mixed]
                status = "accepted-risk"
                by = "ops"
                date = 2026-12-20
                expires = 2028-12-20
                reason = "two years"
                """)
        msg = str(cm.exception)
        self.assertIn("[findings.no-such]: no such finding", msg)
        self.assertIn("[checks.manual]: a check attested accepted-risk needs expires, reason", msg)
        self.assertIn("[checks.optional]: expires: only with status = \"accepted-risk\"", msg)
        self.assertIn("[checks.mixed]: 'expires' is more than a year after 'date'", msg)

    def test_a_finding_accepted_makes_its_check_accepted(self):
        s = self.status("auto", [ev({"hsts": Severity.COULD})], accepted=self.accepted())
        self.assertEqual(s.status, RISK_ACCEPTED)
        self.assertEqual(set(s.acceptances), {"hsts"})
        self.assertIn("hsts is orange (this scan), accepted (orange) by ciso", s.reason)

    def test_a_finding_worse_than_accepted_or_expired_fails(self):
        s = self.status("auto", [ev({"hsts": Severity.MUST})], accepted=self.accepted())
        self.assertEqual(s.status, FAILED)
        self.assertEqual(s.acceptance_ended,
                         "hsts is red, worse than the orange accepted by ciso on 2026-12-20")
        s = self.status("auto", [ev({"hsts": Severity.COULD})],
                        accepted=self.accepted(expires=date(2026, 12, 25)))
        self.assertEqual(s.status, FAILED)
        self.assertIn("the acceptance of hsts by ciso expired on 2026-12-25", s.reason)
        # The last day still holds
        s = self.status("auto", [ev({"hsts": Severity.COULD})],
                        accepted=self.accepted(expires=TODAY))
        self.assertEqual(s.status, RISK_ACCEPTED)

    def test_an_accepted_check_covers_what_is_not_done(self):
        s = self.status("manual", [ev()], self.risk("manual"))
        self.assertEqual(s.status, RISK_ACCEPTED)
        self.assertEqual(s.reason, "risk accepted by ops lead on 2026-12-20, until 2027-06-30: "
                                   "log shipping instead (SEC-9)")
        s = self.status("auto", [ev(sections=["versions"])], self.risk("auto"))
        self.assertEqual(s.status, RISK_ACCEPTED)
        self.assertIn("(SEC-9); not measured: rerun with --tests http", s.reason)
        # Measured green: done, the acceptance is not needed
        self.assertEqual(self.status("auto", [ev({"hsts": Severity.OK})],
                                     self.risk("auto")).status, VERIFIED)

    def test_an_accepted_check_never_covers_a_measured_finding(self):
        s = self.status("auto", [ev({"hsts": Severity.MUST})], self.risk("auto"))
        self.assertEqual(s.status, FAILED)
        self.assertIn("accept the finding itself ([findings.hsts] of the attestation file)",
                      s.conflict)

    def test_an_expired_check_acceptance(self):
        s = self.status("manual", [ev()], self.risk("manual", expires=date(2026, 12, 25)))
        self.assertEqual(s.status, TO_DO)
        self.assertEqual(s.acceptance_ended,
                         "the risk acceptance of the check by ops lead expired on 2026-12-25")

    def test_counted_apart_and_not_done(self):
        comp = completion(PRODUCT, CHECKS[:3], [SRC],
                          [ev({"hsts": Severity.COULD, "dh-params": Severity.OK})],
                          Attestations("a.toml", findings=self.accepted(), today=TODAY))
        total = comp.summary()["total"]
        self.assertEqual((total[RISK_ACCEPTED], total["done"], total["total"]), (1, 0, 3))

    def test_check_changes(self):
        def changes(then, evidence, att=None, accepted=None):
            baseline = {"prod_setup": {"product": "p", "checks": [{"id": "auto",
                                                                   "status": then}]}}
            atts = Attestations("a.toml", {"auto": att} if att else {},
                                findings=accepted or {}, today=TODAY)
            comp = completion(PRODUCT, [CHECKS[0]], [SRC], evidence, atts)
            return compare_checks(baseline, comp, [], set(), set())

        red = [ev({"hsts": Severity.MUST})]
        [ch] = changes("accepted-risk", red, accepted=self.accepted())
        self.assertEqual((ch.kind, ch.after), ("acceptance-ended", "failed"))
        self.assertIn("worse than the orange", ch.note)
        self.assertIn("note", ch.to_dict())
        [ch] = changes("accepted-risk", red)  # the acceptance was removed
        self.assertEqual(ch.kind, "regress")
        [ch] = changes("failed", [ev({"hsts": Severity.COULD})], accepted=self.accepted())
        self.assertEqual((ch.kind, ch.after), ("progress", "accepted-risk"))
        [ch] = changes("verified", [ev({"hsts": Severity.COULD})], accepted=self.accepted())
        self.assertEqual(ch.kind, "regress")
