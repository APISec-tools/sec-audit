"""Production-setup findings: the prod-* rules built from the network probes and the
review of a copied deployment.toml, which the prodscan extension of a scan result
holds."""

import unittest
from datetime import UTC, datetime

from prodscan.configreview import ConfigIssue, ConfigReview
from prodscan.extension import ProdSetupExtension
from prodscan.findings import NAME, PROD_FINDING_IDS, PROD_FINDING_SECTIONS, PROD_RULES
from prodscan.prodsetup import (
    CertProbe,
    CredentialsResult,
    PathProbe,
    PortProbe,
    ProdSetupResult,
)
from tlsscan.constants import TLS12
from tlsscan.findings import Severity, evaluate, unknowns, verdict
from tlsscan.scanner import ScanResult
from tlsscan.x509 import CertInfo


def cert_info() -> CertInfo:
    now = datetime.now(UTC)
    return CertInfo(subject="CN=x", issuer="CN=x", subject_cn="x", subject_org="",
                    not_before=now, not_after=now, sha256="AB" * 32)


def scan(prod=None, config=None) -> ScanResult:
    sections = set()
    if prod is not None:
        sections.add("prodsetup")
    if config is not None:
        sections.add("config")
    r = ScanResult(host="h", port=9447, ip="127.0.0.1", sni="h", sections=sections,
                   started=datetime.now(UTC))
    r.extensions[NAME] = ProdSetupExtension(prod=prod, config=config)
    r.protocols = {TLS12: True}
    return r


def prod(**kw) -> ProdSetupResult:
    base = dict(offset=4, offset_from="the scanned port", outside=False, paths_port=9447,
                scanned_port=9447)
    base.update(kw)
    return ProdSetupResult(**base)


def config(evaluated=(), issues=(), error=None) -> ConfigReview:
    return ConfigReview(path="deployment.toml", rules="wso2-apim", offset=4,
                        evaluated=set(evaluated) | {i.finding for i in issues},
                        issues=list(issues), error=error)


def findings(r: ScanResult) -> dict:
    return {f.id: f for f in evaluate(r) if f.id.startswith("prod-")}


def unknown_ids(r: ScanResult) -> set[str]:
    return {u.id for u in unknowns(r)}


class NoProdSectionTests(unittest.TestCase):
    def test_nothing_without_the_sections(self):
        r = scan()
        self.assertEqual(findings(r), {})
        self.assertEqual(unknown_ids(r), set())
        # Data without its section is ignored, as for every other rule
        r = scan(prod(credentials=CredentialsResult("/x", "admin", "HTTP/1.1 200", 200)),
                 config(evaluated=PROD_FINDING_IDS))
        r.sections = set()
        self.assertEqual(findings(r), {})

    def test_ids_and_sections(self):
        self.assertEqual(len(PROD_RULES), len(PROD_FINDING_IDS))
        self.assertEqual(set(PROD_FINDING_SECTIONS), PROD_FINDING_IDS)
        for fid, sections in PROD_FINDING_SECTIONS.items():
            self.assertLessEqual(sections, {"prodsetup", "config"}, fid)
        # Every id is reached by some rule once its section ran
        page = PathProbe("/p/", "P", ("admin", "portal"), "HTTP/1.1 200", 200)
        r = scan(prod(outside=True, admin_paths=[page], portal_paths=[page],
                      internal_ports=[PortProbe(1, 1, "internal", "X", open=False)]),
                 config(evaluated=PROD_FINDING_IDS))
        self.assertEqual(set(findings(r)), PROD_FINDING_IDS)


class NetworkTests(unittest.TestCase):
    def test_default_certificate_and_plain_http(self):
        p = prod(certs=[CertProbe(9447, 9443, "HTTPS", cert_info(),
                                  default_match="its SHA-256 fingerprint is the shipped one"),
                        CertProbe(8247, 8243, "Gateway", cert_info()),
                        CertProbe(9448, 9444, "Down", error="no TLS handshake: refused")],
                 plain_http=[PortProbe(9767, 9763, "plain-http", "HTTP servlet", "red", True,
                                       "accepts connections", http_status="HTTP/1.1 302"),
                             PortProbe(8284, 8280, "plain-http", "Gateway HTTP", "red", True,
                                       "accepts connections", http_error="no HTTP response"),
                             PortProbe(9999, 9995, "plain-http", "Other", "orange", False,
                                       "refused")])
        f = findings(scan(p))
        ks = f["prod-default-keystore"]
        self.assertEqual(ks.severity, Severity.MUST)
        self.assertEqual(ks.evidence, [
            "port 9447 (HTTPS = 9443 + offset 4): its SHA-256 fingerprint is the shipped one",
            "port 8247 (Gateway = 8243 + offset 4): not the certificate the product ships with"])
        http = f["prod-plain-http"]
        self.assertEqual(http.severity, Severity.MUST)
        self.assertEqual(http.evidence, [
            "port 9767 (HTTP servlet = 9763 + offset 4): answers plain HTTP: HTTP/1.1 302",
            "port 8284 (Gateway HTTP = 8280 + offset 4): accepts connections (no HTTP "
            "answer to GET /)",
            "port 9999 (Other = 9995 + offset 4): refused"])
        self.assertTrue(http.fix)

    def test_plain_http_closed_everywhere_is_green(self):
        p = prod(offset=0, plain_http=[PortProbe(9763, 9763, "plain-http", "HTTP", "red",
                                                 False, "no answer (filtered)")])
        f = findings(scan(p))["prod-plain-http"]
        self.assertEqual((f.severity, f.evidence), (Severity.OK, ["port 9763 (HTTP): no answer "
                                                                  "(filtered)"]))

    def test_inside_the_dmz_exposure_is_unknown(self):
        r = scan(prod(admin_paths=[], internal_ports=[]))
        self.assertNotIn("prod-admin-exposed", findings(r))
        self.assertNotIn("prod-internal-ports", findings(r))
        self.assertLessEqual({"prod-admin-exposed", "prod-internal-ports"}, unknown_ids(r))

    def test_outside_the_dmz(self):
        p = prod(outside=True,
                 admin_paths=[PathProbe("/carbon/", "Console", ("admin",), "HTTP/1.1 302", 302),
                              PathProbe("/services/", "SOAP", ("admin",), "HTTP/1.1 500", 500),
                              PathProbe("/publisher/", "Publisher", ("admin",), "HTTP/1.1 404",
                                        404),
                              PathProbe("/admin/", "Admin", ("admin",), "HTTP/1.1 403", 403),
                              PathProbe("/x/", "X", ("admin",), error="timed out")],
                 internal_ports=[PortProbe(10003, 9999, "internal", "JMX", open=True,
                                           detail="accepts connections"),
                                 PortProbe(4004, 4000, "internal", "Cluster", open=False,
                                           detail="refused")])
        r = scan(p)
        f = findings(r)
        admin = f["prod-admin-exposed"]
        self.assertEqual(admin.severity, Severity.MUST)
        self.assertEqual(admin.evidence[:2], ["GET /carbon/ (Console): HTTP/1.1 302",
                                              "GET /services/ (SOAP): HTTP/1.1 500"])
        self.assertIn("GET /publisher/: HTTP/1.1 404, blocked", admin.evidence)
        self.assertIn("GET /admin/: HTTP/1.1 403, blocked", admin.evidence)
        self.assertIn("GET /x/: no answer (timed out)", admin.evidence)
        internal = f["prod-internal-ports"]
        self.assertEqual(internal.severity, Severity.MUST)
        self.assertEqual(internal.evidence[0],
                         "port 10003 (JMX = 9999 + offset 4): accepts connections")
        self.assertIn("cannot tell which program listens", internal.detail)
        self.assertFalse({"prod-admin-exposed", "prod-internal-ports"} & unknown_ids(r))

    def test_frame_ancestors(self):
        def page(path, code=200, fa=(), xfo=None, cut_off=False):
            return PathProbe(path, path, ("portal",), f"HTTP/1.1 {code}", code,
                             frame_ancestors=[list(s) for s in fa], frame_options=xfo,
                             cut_off=cut_off)
        p = prod(portal_paths=[page("/publisher/", xfo="DENY"),
                               page("/console", fa=[["'none'"]]),
                               page("/devportal/", fa=[["'self'"]]),
                               page("/login", code=302),
                               page("/cut", cut_off=True)],
                 frame_ancestors_none_breaks=True)
        f = findings(scan(p))["prod-frame-ancestors"]
        self.assertEqual(f.severity, Severity.COULD)
        self.assertEqual(f.evidence, [
            "GET /publisher/: no frame-ancestors in Content-Security-Policy (X-Frame-Options: "
            "DENY is no substitute)",
            "GET /console: frame-ancestors 'none', which breaks the product's own pages that "
            "frame these",
            "GET /devportal/: frame-ancestors 'self'"])
        # 'none' is fine where it does not break the product
        p.frame_ancestors_none_breaks = False
        p.portal_paths = p.portal_paths[1:3]
        self.assertEqual(findings(scan(p))["prod-frame-ancestors"].severity, Severity.OK)
        # No page received in full: unknown
        p.portal_paths = [page("/login", code=302), page("/cut", cut_off=True)]
        r = scan(p)
        self.assertNotIn("prod-frame-ancestors", findings(r))
        self.assertIn("prod-frame-ancestors", unknown_ids(r))

    def test_default_credentials(self):
        accepted = CredentialsResult("/scim2/Me", "admin", "HTTP/1.1 200", 200)
        refused = CredentialsResult("/scim2/Me", "admin", "HTTP/1.1 401", 401)
        odd = CredentialsResult("/scim2/Me", "admin", "HTTP/1.1 500", 500)
        f = findings(scan(prod(credentials=accepted)))["prod-default-credentials"]
        self.assertEqual(f.severity, Severity.MUST)
        self.assertEqual(f.evidence, ["GET /scim2/Me with the published default credentials "
                                      "(user admin): HTTP/1.1 200, accepted"])
        self.assertEqual(findings(scan(prod(credentials=refused)))["prod-default-credentials"]
                         .severity, Severity.OK)
        r = scan(prod(credentials=odd))
        self.assertNotIn("prod-default-credentials", findings(r))
        [u] = [u for u in unknowns(r) if u.id == "prod-default-credentials"]
        self.assertIn("not retried", u.detail)
        # Not tried (no opt-in): neither a finding nor an unknown
        r = scan(prod())
        self.assertNotIn("prod-default-credentials", findings(r))
        self.assertNotIn("prod-default-credentials", unknown_ids(r))

    def test_an_offset_from_the_review_counts_only_with_it(self):
        """The probes took it from deployment.toml: the network did not show it."""
        p = prod(offset=0, offset_from="deployment.toml")
        r = scan(p)  # the probes without the review (another target of a fleet system)
        self.assertNotIn("prod-default-ports", findings(r))
        # Not a lost check: an unknown says where the offset is judged
        [u] = [u for u in unknowns(r) if u.id == "prod-default-ports"]
        self.assertEqual(u.title, "Port offset: from the configuration review")
        self.assertIn("offset 0 of deployment.toml", u.detail)
        f = findings(scan(p, config(evaluated={"prod-default-ports"})))["prod-default-ports"]
        self.assertIn("port offset 0 (from deployment.toml)", f.evidence)

    def test_port_offset(self):
        f = findings(scan(prod(offset=0, offset_from="--port-offset")))["prod-default-ports"]
        self.assertEqual((f.severity, f.evidence),
                         (Severity.COULD, ["port offset 0 (from --port-offset)"]))
        self.assertEqual(findings(scan(prod()))["prod-default-ports"].severity, Severity.OK)
        r = scan(prod(offset=0, offset_known=False, scanned_port=443))
        self.assertNotIn("prod-default-ports", findings(r))
        [u] = [u for u in unknowns(r) if u.id == "prod-default-ports"]
        self.assertIn("443 is not one of the product's ports", u.detail)
        # The configuration settles it
        r = scan(prod(offset=0, offset_known=False, scanned_port=443),
                 config(evaluated={"prod-default-ports"}))
        self.assertEqual(findings(r)["prod-default-ports"].severity, Severity.OK)
        self.assertNotIn("prod-default-ports", unknown_ids(r))

    def test_no_certificate_read(self):
        r = scan(prod(certs=[CertProbe(9447, 9443, "HTTPS", error="no TLS handshake: refused")]))
        self.assertNotIn("prod-default-keystore", findings(r))
        [u] = [u for u in unknowns(r) if u.id == "prod-default-keystore"]
        self.assertIn("port 9447: no TLS handshake: refused", u.detail)


class ConfigTests(unittest.TestCase):
    def test_config_issues_and_merge(self):
        c = config(issues=[
            ConfigIssue("prod-default-keystore", "orange", "truststore.password", "shipped"),
            ConfigIssue("prod-plaintext-secrets", "orange", "a.password", "plain"),
            ConfigIssue("prod-datastore", "red", "database.apim_db.url", "H2")],
            evaluated={"prod-tryit"})
        p = prod(certs=[CertProbe(9447, 9443, "HTTPS", cert_info())])
        f = findings(scan(p, c))
        ks = f["prod-default-keystore"]
        self.assertEqual(ks.severity, Severity.COULD)  # the worst of the two sources
        self.assertEqual(ks.evidence, [
            "deployment.toml: truststore.password: shipped",
            "port 9447 (HTTPS = 9443 + offset 4): not the certificate the product ships with"])
        self.assertEqual(f["prod-datastore"].severity, Severity.MUST)
        self.assertEqual(f["prod-plaintext-secrets"].evidence,
                         ["deployment.toml: a.password: plain"])
        tryit = f["prod-tryit"]
        self.assertEqual((tryit.severity, tryit.title), (Severity.OK, "Try-It tool disabled"))
        # Not reviewed: no finding
        self.assertNotIn("prod-wsdl-secret", f)
        self.assertEqual(verdict(evaluate(scan(p, c))), Severity.MUST)

    def test_green_says_only_what_the_file_shows(self):
        """No user store in deployment.toml is LDAP read-write; secondary user stores
        live elsewhere, so the title claims nothing about them."""
        f = findings(scan(config=config(evaluated={"prod-userstore-read-only"})))
        self.assertEqual((f["prod-userstore-read-only"].severity, f["prod-userstore-read-only"].title),
                         (Severity.OK, "No read-write LDAP or Active Directory user store in "
                                       "deployment.toml"))

    def test_unreadable_config(self):
        r = scan(config=config(error="not valid TOML: Invalid value (at line 3, column 9)"))
        self.assertEqual(findings(r), {})
        [u] = [u for u in unknowns(r) if u.id == "config"]
        self.assertIn("line 3", u.detail)

    def test_evidence_is_printable(self):
        p = prod(outside=True,
                 admin_paths=[PathProbe("/carbon/", "Console", ("admin",),
                                        "HTTP/1.1 200 \\x1b[31m", 200)])
        for f in evaluate(scan(p)):
            for line in [f.title, f.detail, f.fix, *f.evidence]:
                self.assertTrue(line.isprintable(), line)


if __name__ == "__main__":
    unittest.main()
