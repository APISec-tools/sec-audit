"""prodscan's readable pages: the attestation file as HTML (--attest-html), the
production checklists as a catalogue (--kb-html), the ids and links of the HTML report,
and the hints that point a wrong id in an attestation file to the right one."""

import contextlib
import dataclasses
import io
import re
import unittest
from datetime import date, timedelta
from unittest import mock

from prodscan.attestview import render_attestations_html
from prodscan.cli import EXIT_ERROR, EXIT_MUST, EXIT_OK, main
from prodscan.completion import AttestationError, load_attestations
from prodscan.kb import ProdKB
from prodscan.kbview import render_prod_kb_html
from tests.prod.test_configreview import IS_SHIPPED
from tlsscan.findings import Severity
from tests.prod.test_inventory import no_network
from tests.prod.test_prod_cli import Files, Run

KB = ProdKB.load()
TODAY = date(2026, 12, 30)
IS_CHECKS = KB.prod_checks("wso2-is")

ATTEST = f"""
product = "wso2-is"

[findings."prod-admin-exposed"]
severity = "red"
by = "FCTO"
date = 2026-12-30
expires = 2027-03-28
reason = "Admin console needed for demos <script>x</script>"

[findings."prod-datastore"]
severity = "red"
by = "dba"
date = 2026-12-20
expires = {(TODAY + timedelta(days=10)).isoformat()}
reason = "Migration planned"

[checks."security-updates"]
status = "done"
by = "ops"
date = 2026-12-29
note = "update level 42 \\u001b[2J"

[checks."os-user"]
status = "not-done"
by = ""
"""


EVIL = "javascript:alert(1)"


def evil_checks():
    return [dataclasses.replace(c, source=EVIL) for c in IS_CHECKS]


class WebLinkTests(unittest.TestCase):
    """A guideline URL that is not http(s) is shown as text on every page."""

    def test_attestation_page(self):
        files = Files()
        self.addCleanup(files.close)
        att = load_attestations(files.write("a.toml", ATTEST), IS_CHECKS, "wso2-is",
                                today=TODAY)
        page = render_attestations_html(KB.products["wso2-is"], evil_checks(), att)
        self.assertIn(EVIL, page)
        self.assertNotIn("href='javascript", page)

    def test_report(self):
        """The completion report's guideline links. The loader refuses such a source,
        so this renders a completion built around it."""
        from prodscan.completion import Evidence, completion
        from prodscan.report import prod_html, prod_overview
        from tlsscan.extension import HtmlContext
        comp = completion(KB.products["wso2-is"], evil_checks(), [EVIL],
                          [Evidence("this scan", None, {}, {"config"}, scanned=True)])
        parts = []
        for render in (prod_overview, prod_html):
            render(None, comp, HtmlContext(parts.append, {}, {}))
        page = "".join(parts)
        self.assertIn(f"Guidelines: {EVIL}", page)
        self.assertIn(f"Guideline: {EVIL}", page)
        self.assertNotIn("href='javascript", page)


class NotApplicableTests(unittest.TestCase):
    """Not applicable is one list of two kinds, kept apart: measured on this setup
    (the scan found nothing to judge) and attested."""

    def test_both_kinds_in_one_list_each_with_its_count(self):
        from prodscan.completion import (
            NOT_APPLICABLE,
            NOT_APPLICABLE_SETUP,
            Attestation,
            Attestations,
            Evidence,
            ProdCheck,
            completion,
        )
        from prodscan.report import _check_json, _table_summary, prod_html, prod_overview
        from tlsscan.extension import HtmlContext, SummaryContext
        from tlsscan.report import Style
        src = "https://example.test/g"
        checks = [ProdCheck("no-cbc", "runtime", "No CBC", src, "p", ("cbc",)),
                  ProdCheck("ldap", "runtime", "LDAP", src, "p", (), None, "Ask.",
                            applies_if="LDAP is used")]
        ev = Evidence("this scan", None, {}, {"ciphers"}, scanned=True,
                      not_applicable={"cbc": "TLS 1.2 is off <b>."})
        att = Attestations("a.toml", {"ldap": Attestation("ldap", "not-applicable", "ops",
                                                          date(2026, 12, 20))})
        comp = completion(KB.products["wso2-is"], checks, [src], [ev], att)
        self.assertEqual([c.status for c in comp.checks], [NOT_APPLICABLE_SETUP, NOT_APPLICABLE])
        parts = []
        for render in (prod_overview, prod_html):
            render(None, comp, HtmlContext(parts.append, {}, {}))
        page = "".join(parts)
        self.assertIn("<th title='measured: nothing to judge on this setup'>N/A setup</th>", page)
        self.assertIn("N/A attested</th>", page)
        [group] = re.findall(r"<h3 class='group' id='prod-na'>.*?(?=<h3 |$)", page, re.S)
        self.assertLess(group.index("not applicable (setup)"),
                        group.index("not applicable (attested)"))
        self.assertIn("<a href='#finding-cbc'><code>cbc</code></a> not applicable: "
                      "TLS 1.2 is off &lt;b&gt;.", group)
        row = _check_json(comp.checks[0])["verified_by"][0]
        self.assertEqual((row["severity"], row["from"], row["not_applicable"]),
                         (None, "this scan", "TLS 1.2 is off <b>."))
        lines = []
        _table_summary(comp, SummaryContext(Style(False), lines.append,
                                                lambda t, i: lines.append(t), {}))
        head = next(x for x in lines if "n/a setup" in x)
        total = next(x for x in lines if x.strip().startswith("total"))
        self.assertIn("n/a attested", head)
        self.assertEqual(total.split()[-3:], ["1", "1", "0"])  # setup, attested, total (no %)


class NotApplicableFindingsNoteTests(unittest.TestCase):
    """The summary table counts checks; the findings measured not applicable are
    accounted for under it, each with the checks it is behind (or none)."""

    def test_every_not_applicable_finding_is_accounted_for(self):
        from prodscan.completion import Evidence, ProdCheck, completion
        from prodscan.report import _table_summary, prod_overview
        from tlsscan.extension import HtmlContext, SummaryContext
        from tlsscan.report import Style
        src = "https://example.test/g"
        checks = [ProdCheck("strong-tls", "runtime", "Strong <TLS>", src, "p", ("tls12", "cbc")),
                  ProdCheck("hsts", "runtime", "HSTS", src, "p", ("hsts",))]
        ev = Evidence("this scan", None, {"tls12": Severity.OK, "hsts": Severity.OK},
                      {"ciphers"}, scanned=True,
                      not_applicable={"cbc": "TLS 1.2 is off.", "renegotiation": "TLS 1.3 only.",
                                      "compression": "TLS 1.3 only."})
        comp = completion(KB.products["wso2-is"], checks, [src], [ev])
        parts = []
        prod_overview(None, comp, HtmlContext(parts.append, {}, {}))
        page = "".join(parts)
        self.assertIn("3 findings had nothing to judge on this setup", page)
        self.assertIn("cbc: behind <a href='#check-strong-tls'>Strong &lt;TLS&gt;</a> "
                      "<code class='fid'>strong-tls</code> (verified)", page)
        self.assertIn("renegotiation, compression: behind no check of WSO2 Identity Server",
                      page)
        lines = []
        ctx = SummaryContext(Style(False), lines.append, lambda t, i: lines.append(t), {})
        from prodscan.report import _na_note_text
        self.assertIn("cbc: behind strong-tls (verified)",
                      _na_note_text(comp, lambda cs: cs.check.id))
        _table_summary(comp, ctx)  # the table itself is unchanged
        # None measured: no note
        comp = completion(KB.products["wso2-is"], checks, [src],
                          [Evidence("this scan", None, {}, set(), scanned=True)])
        self.assertIsNone(_na_note_text(comp, lambda cs: cs.check.id))


class AttestationPageTests(unittest.TestCase):
    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)
        self.path = self.files.write("a.toml", ATTEST)
        self.att = load_attestations(self.path, IS_CHECKS, "wso2-is", today=TODAY)
        self.page = render_attestations_html(KB.products["wso2-is"], IS_CHECKS, self.att)

    def test_accepted_risks_with_their_terms(self):
        risks = self.page.split("Accepted risks</h2>")[1].split("<h2>")[0]
        self.assertIn("<code class='fid'>prod-admin-exposed</code>", risks)
        self.assertIn('[findings."prod-admin-exposed"]', risks)
        self.assertIn("88 days left", risks)
        self.assertIn('<span class="tag orange">10 days left</span>', risks)  # ending soon
        # The one ending first comes first
        self.assertLess(risks.index("prod-datastore"), risks.index("prod-admin-exposed"))

    def test_an_expired_acceptance_is_flagged(self):
        att = load_attestations(self.path, IS_CHECKS, "wso2-is", today=date(2027, 4, 1))
        page = render_attestations_html(KB.products["wso2-is"], IS_CHECKS, att)
        self.assertIn('<span class="tag red">expired 4 days ago</span>', page)

    def test_an_acceptance_holds_through_its_last_day(self):
        for today, tag in ((date(2027, 3, 28), '<span class="tag orange">0 days left</span>'),
                           (date(2027, 3, 29), '<span class="tag red">expired 1 day ago</span>')):
            with self.subTest(today):
                att = load_attestations(self.path, IS_CHECKS, "wso2-is", today=today)
                page = render_attestations_html(KB.products["wso2-is"], IS_CHECKS, att)
                row = page.split("prod-admin-exposed</code>")[1].split("</tr>")[0]
                self.assertIn(tag, row)

    def test_answers_and_open_checks(self):
        answers = self.page.split("<h2>Answers</h2>")[1].split("<h2 class='red'>")[0]
        self.assertIn("<code class='fid'>security-updates</code>", answers)
        self.assertIn('<span class="tag green">done</span>', answers)
        self.assertNotIn("os-user", answers)  # not done: it is open
        manual = [c for c in IS_CHECKS if c.manual]
        open_ = self.page.split("<h2 class='red'>Open")[1]
        self.assertIn(f"<small>{len(manual) - 1}</small>", open_[:20])
        self.assertIn('[checks."os-user"]', open_)
        self.assertNotIn("<code class='fid'>security-updates</code>", open_)
        self.assertIn(f"{len(manual) - 1} of {len(manual)} manual checks open", self.page)

    def test_the_file_text_is_escaped_and_cleaned(self):
        self.assertNotIn("<script>", self.page)
        self.assertIn("&lt;script&gt;", self.page)
        self.assertNotIn("\x1b", self.page)
        self.assertIn("\\x1b[2J", self.page)


class AttestationCliTests(unittest.TestCase):
    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)
        self.path = self.files.write("a.toml", ATTEST)

    def test_writes_the_page_and_sends_nothing(self):
        out_file = str(self.files.dir / "att.html")
        with no_network():
            code, out, _ = Run("--product", "wso2-is", "--attest", self.path,
                               "--attest-html", out_file)()
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Written: ", out)
        self.assertIn("Attestations: WSO2 Identity Server",
                      (self.files.dir / "att.html").read_text())

    def test_needs_the_file_and_no_target(self):
        for argv, error in ((["--attest-html", "x.html"], "give the file to show with --attest"),
                            (["https://h.test", "--attest", self.path, "--attest-html", "x"],
                             "give no target")):
            err = io.StringIO()
            with self.subTest(argv), contextlib.redirect_stderr(err), \
                    self.assertRaises(SystemExit) as cm:
                main(["--product", "wso2-is", *argv])
            self.assertEqual(cm.exception.code, EXIT_ERROR)
            self.assertIn(error, err.getvalue())

    def test_a_bad_file_writes_no_page(self):
        bad = self.files.write("bad.toml", '[findings."prod_setup.paths"]\nseverity = "red"\n')
        out_file = self.files.dir / "att.html"
        code, _, err = Run("--product", "wso2-is", "--attest", bad,
                           "--attest-html", str(out_file))()
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("finding ids look like prod-admin-exposed", err)
        self.assertFalse(out_file.exists())


class IdHintTests(unittest.TestCase):
    """The ids a user is most likely to get wrong in an attestation file."""

    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)

    def errors(self, text):
        with self.assertRaises(AttestationError) as cm:
            load_attestations(self.files.write("a.toml", text), IS_CHECKS, "wso2-is",
                              today=TODAY)
        return str(cm.exception)

    def test_a_check_id_in_a_findings_table_and_the_other_way_round(self):
        msg = self.errors('[findings."block-admin-contexts"]\nseverity = "red"\n'
                          '[checks."prod-admin-exposed"]\nstatus = "done"\n')
        self.assertIn('block-admin-contexts is a check: answer it in its '
                      '[checks."block-admin-contexts"] table', msg)
        self.assertIn('prod-admin-exposed is a finding: accept it in its own '
                      '[findings."prod-admin-exposed"] table', msg)

    def test_a_json_path_is_not_a_finding_id(self):
        msg = self.errors('[findings."prod_setup.paths"]\nseverity = "red"\n')
        self.assertIn("finding ids look like prod-admin-exposed or cbc", msg)

    def test_a_close_match_is_suggested(self):
        msg = self.errors('[findings."prod-admin-exposd"]\nseverity = "red"\n')
        self.assertIn("did you mean prod-admin-exposed?", msg)

    def test_a_top_level_key_below_a_table(self):
        msg = self.errors('[findings."prod-admin-exposed"]\nseverity = "red"\nby = "x"\n'
                          'date = 2026-12-30\nexpires = 2027-01-30\nreason = "r"\n'
                          'product = "wso2-is"\n')
        self.assertIn("product is a top-level key: in TOML, a key below a [table] line "
                      "belongs to that table", msg)

    def test_the_template_example_loads_once_uncommented(self):
        """The trap the template used to set: its [findings] example, uncommented,
        took the product line that followed it into the table."""
        _, out, _ = Run("--product", "wso2-is", "--attest-template")()
        self.assertLess(out.index('product = "wso2-is"'), out.index("[findings."))
        lines = out.splitlines()
        start = lines.index('# [findings."prod-plain-http"]')
        for i in range(start, start + 7):
            lines[i] = lines[i][2:]
        lines[start + 2] = 'by = "ops"'
        lines[start + 5] = 'reason = "planned"'
        att = load_attestations(self.files.write("t.toml", "\n".join(lines)), IS_CHECKS,
                                "wso2-is")
        self.assertIn("prod-plain-http", att.findings)


class CatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = render_prod_kb_html(KB, TODAY)

    def test_every_check_of_every_product(self):
        for pid in KB.checklist_products():
            section = self.page.split(f"id='product-{pid}'")[1].split("<section")[0]
            for c in KB.prod_checks(pid):
                card = section.split(f"id='check-{pid}-{c.id}'")[1].split("<div class='card'")[0]
                self.assertIn(f"<code class='fid'>{c.id}</code>", card, (pid, c.id))
                self.assertIn(f"data-section='{c.section}'", section.split(
                    f"id='check-{pid}-{c.id}'")[1][:200])
                if c.manual:
                    self.assertIn(f"[checks.&quot;{c.id}&quot;]", card)
            for part in ("checks", "probes", "fixes"):
                self.assertIn(f"id='{part}-{pid}'", section)
        anchors = set(re.findall(r" id='([^']+)'", self.page))
        self.assertEqual(set(re.findall(r"href='#([^']+)'", self.page)) - anchors, set())

    def test_filters(self):
        groups = re.findall(r"<div class='filter-group' data-key='([^']+)'", self.page)
        self.assertEqual(groups, ["product", "kind", "section", "mode"])
        modes = set(re.findall(r"data-mode='([^']+)'", self.page))
        self.assertEqual(modes, {"measured", "manual", "both"})
        kinds = set(re.findall(r"data-kind='([^']+)'", self.page))
        self.assertEqual(kinds, {"check", "fix", "probe", "finding"})

    def test_shared_checks_name_their_file(self):
        pid = KB.checklist_products()[0]
        shared = [c for c in KB.prod_checks(pid) if c.product_id != pid]
        self.assertTrue(shared)
        self.assertIn(f"title='from {KB.products[shared[0].product_id].name}'>"
                      f"{shared[0].product_id}</span>", self.page)

    def test_the_probe_password_is_never_shown(self):
        sentinel = "Sentinel-Pw-7c1e"
        real = ProdKB.prod_profile

        def profile(self, pid):
            prof = real(self, pid)
            if prof is not None and prof.credentials_probe is not None:
                prof = dataclasses.replace(prof, credentials_probe=dataclasses.replace(
                    prof.credentials_probe, password=sentinel))
            return prof
        with mock.patch.object(ProdKB, "prod_profile", profile):
            page = render_prod_kb_html(KB, TODAY)
        self.assertIn("published default credentials", page)
        self.assertNotIn(sentinel, page)

    def test_cli(self):
        code, out, _ = Run("--kb-html", "-")()
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(out.startswith("<!DOCTYPE html>"))
        self.assertEqual(len(re.findall(r"<section class='product' data-product=", out)),
                         len(KB.checklist_products()))


class ReportNavigationTests(unittest.TestCase):
    """The HTML report gives ids, not the whole checklist, and every count in its
    summary tables leads to the checks or findings it counts."""

    @classmethod
    def setUpClass(cls):
        files = Files()
        try:
            config = files.write("deployment.toml", IS_SHIPPED)
            run = Run("--product", "wso2-is", "--config", config)
            cls.code, _, _ = run()
            cls.html, cls.json = run.reports["html"], run.json
        finally:
            files.close()

    def anchors(self):
        return set(re.findall(r" id='([^']+)'", self.html))

    def test_every_link_lands(self):
        self.assertEqual(self.code, EXIT_MUST)
        links = set(re.findall(r"href='#([^']+)'", self.html))
        self.assertTrue(links)
        self.assertEqual(links - self.anchors(), set())

    def test_the_summary_comes_first(self):
        """The verdict, then the production table, then the findings and the checks."""
        order = [self.html.index(x) for x in (
            "<section class='verdict'>", "<table class='prod-summary'>", "<h2 id='group-",
            "<h2 id='prod-setup'>", "<h3 class='group' id='prod-failed'>")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(self.html.count("<table class='prod-summary'>"), 1)

    def test_summary_counts_link_to_their_section(self):
        table = self.html.split("<table class='prod-summary'>")[1].split("</table>")[0]
        checks = self.json["prod_setup"]["checks"]
        keys = {"failed": "failed", "to-do": "todo"}
        for status, key in keys.items():
            for section in {c["section"] for c in checks if c["status"] == status}:
                self.assertIn(f"href='#prod-{key}-{section}'", table)
                part = self.html.split(f"id='prod-{key}-{section}'")[1].split("<h4")[0]
                for c in checks:
                    if c["status"] == status and c["section"] == section:
                        self.assertIn(f"id='check-{c['id']}'", part)
        self.assertNotIn("href='#prod-accepted", table)   # none accepted: no link to nothing

    def test_ids_and_hints_without_the_whole_checklist(self):
        self.assertNotIn("id='checklist'", self.html)
        manual = {c.id for c in IS_CHECKS if c.manual}
        for c in self.json["prod_setup"]["checks"]:
            self.assertIn(f"<code class='fid'>{c['id']}</code>", self.html)
            if c["status"] == "to-do" and c["id"] in manual:
                self.assertIn(f'[checks.&quot;{c["id"]}&quot;]', self.html)
        for c in self.json["prod_setup"]["checks"]:
            if c["status"] == "failed":
                for m in c["verified_by"]:
                    if m["severity"] in ("red", "orange"):
                        self.assertIn(f'[findings.&quot;{m["id"]}&quot;]', self.html)

    def test_measured_and_attested_apart(self):
        """Done is split by evidence: measured by a scan, or attested only; each count
        leads to its own checks, and an accepted risk is neither."""
        files = Files()
        self.addCleanup(files.close)
        config = files.write("deployment.toml", IS_SHIPPED)
        attest = files.write("a.toml", 'product = "wso2-is"\n\n[checks."os-user"]\n'
                             'status = "done"\nby = "ops"\ndate = 2026-12-29\n')
        run = Run("--product", "wso2-is", "--config", config, "--attest", attest)
        _, out, _ = run()
        page = run.reports["html"]
        table = page.split("<table class='prod-summary'>")[1].split("</table>")[0]
        self.assertIn("<th>Measured</th><th>Attested</th>", table)
        self.assertIn("href='#prod-attested-os'>1</a>", table)
        attested = page.split("id='prod-attested'")[1].split("<h3 class='group'")[0]
        self.assertIn("id='check-os-user'", attested)
        total = run.json["prod_setup"]["summary"]["total"]
        if total["measured"]:
            measured = page.split("id='prod-measured'")[1].split("<h3 class='group'")[0]
            self.assertNotIn("id='check-os-user'", measured)
        else:
            self.assertNotIn("id='prod-measured'", page)
        self.assertEqual(total["measured"] + total["attested"], total["done"])
        self.assertEqual(total["attested"], 1)
        self.assertRegex(out, r"measured\s+attested\s+failed")

    def test_every_id_is_unique(self):
        ids = re.findall(r" id='([^']+)'", self.html)
        self.assertEqual(sorted(i for i in set(ids) if ids.count(i) > 1), [])

    def test_an_accepted_finding_and_its_check_read_alike_and_link_each_other(self):
        """One decision, two levels: the finding (the verdict) and the guideline check
        it measures (the completion), under one label, each card linking to the
        other, and the navigation bar setting the two parts apart."""
        from tests.prod.test_prod_cli import acceptances
        bad = [f["id"] for f in self.json["findings"] if f["severity"] != "green"]
        files = Files()
        self.addCleanup(files.close)
        config = files.write("deployment.toml", IS_SHIPPED)
        attest = files.write("a.toml", 'product = "wso2-is"\n\n' + acceptances(bad))
        run = Run("--product", "wso2-is", "--config", config, "--attest", attest, "--no-color")
        _, out, _ = run()
        page = run.reports["html"]
        self.assertNotIn("isk accepted", page + out)
        accepted = [c for c in run.json["prod_setup"]["checks"]
                    if c["status"] == "accepted-risk"]
        self.assertTrue(accepted)
        for c in accepted:
            card = page.split(f"id='check-{c['id']}'")[1].split("</div>")[0]
            for m in c["verified_by"]:
                if m["severity"] in ("red", "orange"):
                    self.assertIn(f"href='#finding-{m['id']}'", card)
                    finding = page.split(f"id='finding-{m['id']}'")[1].split(
                        "<div class='card")[0]
                    self.assertIn(f"href='#check-{c['id']}'", finding)
                    self.assertIn("(accepted risk)", finding)
        nav = page.split("<nav class='jump'>")[1].split("</nav>")[0]
        self.assertEqual(nav.count(">Accepted risk "), 2)
        order = [nav.index(x) for x in ("href='#group-accepted'", "class='sep'",
                                        "href='#prod-setup'", "href='#prod-accepted'",
                                        "class='sep'", "href='#details'")]
        self.assertEqual(order[:4], sorted(order[:4]))
        self.assertEqual(nav.count("class='sep'"), 2)
        self.assertFalse(nav.split("</a>")[-1].strip())   # no separator last
        links = set(re.findall(r"href='#([^']+)'", page))
        self.assertEqual(links - set(re.findall(r" id='([^']+)'", page)), set())

    def test_every_check_and_group_shows_its_shape_not_only_a_colour(self):
        """Red and green look alike to many colour-blind readers: every check card and
        group heading starts with its level's shape, and the failed and accepted
        segments of the progress bars are patterned."""
        from tlsscan.report import MARKS
        shape = {"failed": MARKS["red"], "to-do": MARKS["none"], "accepted-risk": MARKS["grey"]}
        cards = {c["id"]: c["status"] for c in self.json["prod_setup"]["checks"]}
        found = re.findall(r"<div class='card \w+' id='check-([^']+)'><h3>(.{0,60})", self.html)
        self.assertTrue(found)
        for cid, h3 in found:
            self.assertRegex(h3, rf"^<i class='mark \w+' aria-hidden='true'>"
                                 rf"{re.escape(shape[cards[cid]])}</i>")
        for h3 in re.findall(r"<h3 class='group' id='prod-\w+'>(.{0,40})", self.html):
            self.assertTrue(h3.startswith("<i class='mark "), h3)
        for segment in ("failed", "accepted"):   # the measured one is solid
            self.assertRegex(self.html, rf"\.bar i\.{segment}[^{{]*\{{background:repeating-linear-gradient")

    def test_navigation_bar_names_every_group(self):
        nav = self.html.split("<nav class='jump'>")[1].split("</nav>")[0]
        for anchor in ("top", "prod-setup", "prod-failed", "prod-todo", "details"):
            self.assertIn(f"href='#{anchor}'", nav)
        self.assertNotIn("href='#prod-accepted'", nav)


if __name__ == "__main__":
    unittest.main()
