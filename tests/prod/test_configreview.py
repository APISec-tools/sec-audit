"""The offline review of a copied deployment.toml (tlsscan/configreview.py)."""

import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from prodscan import configreview
from prodscan.configreview import (
    IS_SHIPPED_ENCRYPTION_KEY,
    SHIPPED_APP_HASH,
    flatten,
    jdbc_tls,
    review,
)
from prodscan.findings import PROD_FINDING_IDS
from prodscan.kb import BUILTIN_DIR, ProdKB

# The shape of the files the products ship (values as in their default.json)
APIM_SHIPPED = """
[server]
hostname = "localhost"
server_role = "default"

[super_admin]
username = "admin"
password = "admin"
create_admin_account = true

[user_store]
type = "database_unique_id"

[database.apim_db]
type = "h2"
url = "jdbc:h2:./repository/database/WSO2AM_DB;DB_CLOSE_ON_EXIT=FALSE"
username = "wso2carbon"
password = "wso2carbon"

[database.shared_db]
type = "h2"
url = "jdbc:h2:./repository/database/WSO2SHARED_DB;DB_CLOSE_ON_EXIT=FALSE"
username = "wso2carbon"
password = "wso2carbon"

[keystore.tls]
file_name = "wso2carbon.jks"
type = "JKS"
password = "wso2carbon"
alias = "wso2carbon"
key_password = "wso2carbon"

[[apim.gateway.environment]]
name = "Default"
username = "${admin.username}"
password = "${admin.password}"
"""

APIM_HARDENED = """
[server]
hostname = "apim.example.com"
offset = 10

[super_admin]
username = "admin"
password = "$secret{admin_password}"
create_admin_account = true

[user_store]
type = "read_only_ldap_unique_id"
connection_url = "ldaps://ldap.example.com:636"
connection_name = "uid=apim,ou=system"
connection_password = "$secret{ldap_password}"

[database.apim_db]
type = "postgre"
url = "jdbc:postgresql://db.example.com:5432/apim_db?sslmode=verify-full"
username = "apim_user"
password = "$secret{apim_db_password}"

[database.shared_db]
type = "mysql"
url = "jdbc:mysql://db.example.com:3306/shared_db?sslMode=VERIFY_IDENTITY"
username = "shared_user"
password = "$env{SHARED_DB_PASSWORD}"

[database.local]
url = "jdbc:h2:./repository/database/WSO2CARBON_DB;DB_CLOSE_ON_EXIT=FALSE"

[keystore.primary]
file_name = "apim-primary.jks"
type = "JKS"
password = "$secret{keystore_password}"
alias = "apim"
key_password = "$secret{key_password}"

[keystore.tls]
file_name = "apim-tls.jks"
type = "JKS"
password = "$secret{tls_keystore_password}"
alias = "apim-tls"
key_password = "$secret{tls_key_password}"

[truststore]
file_name = "client-truststore.jks"
type = "JKS"
password = "$secret{truststore_password}"

[identity.auth_framework.endpoint]
app_password = "$secret{app_password}"

[account_recovery.endpoint.auth]
hash = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"

[transport.http]
enable = false

[transport.passthru_http.listener]
enable = false

[encryption]
key = "$secret{encryption_key}"

[system.parameter]
tryItFunctionalityDisabled = true

[apim.devportal]
url_generation_secret = "$secret{url_generation_secret}"

[[apim.gateway.environment]]
name = "Default"
username = "$ref{super_admin.username}"
password = "$ref{super_admin.password}"

[synapse_properties]
'limit_java_class_access_in_scripts.enable' = true
'limit_java_class_access_in_scripts.list_type' = "ALLOW_LIST"
'limit_java_class_access_in_scripts.class_prefixes' = "java.lang.String"
'limit_java_native_object_access_in_scripts.enable' = true
'synapse.mediators.access.control.mode' = "ALLOW_LIST"
'synapse.mediators.access.control.list' = "log,property"

[secrets]
admin_password = "Q2lwaGVyVGV4dEFkbWlu"
keystore_password = "Q2lwaGVyVGV4dEtleXN0b3Jl"
"""

IS_SHIPPED = """
[server]
hostname = "localhost"
node_ip = "127.0.0.1"

[super_admin]
username = "admin"
password = "admin"
create_admin_account = true

[user_store]
type = "database_unique_id"

[database.identity_db]
type = "h2"
url = "jdbc:h2:./repository/database/WSO2IDENTITY_DB;DB_CLOSE_ON_EXIT=FALSE"
username = "wso2carbon"
password = "wso2carbon"

[database.shared_db]
type = "h2"
url = "jdbc:h2:./repository/database/WSO2SHARED_DB;DB_CLOSE_ON_EXIT=FALSE"
username = "wso2carbon"
password = "wso2carbon"

[keystore.primary]
file_name = "wso2carbon.p12"
password = "wso2carbon"
type = "PKCS12"

[truststore]
file_name = "client-truststore.p12"
password = "wso2carbon"
type = "PKCS12"

[account_recovery.endpoint.auth]
hash = "66cd9688a2ae068244ea01e70f0e230f5623b7fa4cdecb65070a09ec06452262"

[identity.auth_framework.endpoint]
app_password = "dashboard"
"""

IS_HARDENED = """
[server]
hostname = "is.example.com"
offset = 1

[super_admin]
username = "admin"
password = "$secret{admin_password}"

[user_store]
type = "database_unique_id"

[database.identity_db]
url = "jdbc:sqlserver://db.example.com:1433;databaseName=identity;encrypt=true"
username = "is_user"
password = "$secret{identity_db_password}"

[database.shared_db]
url = "jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=db)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=is)))"
username = "is_shared"
password = "$secret{shared_db_password}"

[keystore.primary]
file_name = "is-primary.p12"
password = "$secret{primary_password}"
type = "PKCS12"

[keystore.internal]
file_name = "is-internal.p12"
password = "$secret{internal_password}"
type = "PKCS12"

[keystore.tls]
file_name = "is-tls.p12"
password = "$secret{tls_password}"
type = "PKCS12"

[truststore]
file_name = "client-truststore.p12"
password = "$secret{truststore_password}"
type = "PKCS12"

[identity.auth_framework.endpoint]
app_password = "$secret{app_password}"

[account_recovery.endpoint.auth]
hash = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"

[transport.http]
enabled = false

[encryption]
key = "$secret{encryption_key}"

[oauth]
restricted_query_parameters = ["username", "password", "client_secret", "code_verifier"]
"""

APIM_IDS = {"prod-default-ports", "prod-default-credentials", "prod-default-keystore",
            "prod-plaintext-secrets", "prod-commented-secrets", "prod-client-credentials",
            "prod-datastore",
            "prod-userstore-read-only", "prod-plain-http", "prod-encryption-key",
            "prod-tryit", "prod-script-access", "prod-mediator-access", "prod-wsdl-secret"}
IS_IDS = (APIM_IDS - {"prod-tryit", "prod-script-access", "prod-mediator-access",
                      "prod-wsdl-secret"}
          | {"prod-sensitive-query"})


class ReviewTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def review(self, text: str, rules: str = "wso2-apim", name="deployment.toml"):
        path = self.dir / name
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        return review(path, rules)

    def issues(self, r, finding=None) -> set[tuple[str, str, str]]:
        return {(i.finding, i.severity, i.where) for i in r.issues
                if finding is None or i.finding == finding}


class ShippedAndHardenedTests(ReviewTestCase):
    def test_apim_as_shipped(self):
        r = self.review(APIM_SHIPPED)
        self.assertIsNone(r.error)
        self.assertEqual(r.offset, 0)
        self.assertEqual(self.issues(r) - self.issues(r, "prod-plaintext-secrets"), {
            ("prod-default-ports", "orange", "server.offset (not set)"),
            ("prod-default-credentials", "red", "super_admin.password"),
            ("prod-default-keystore", "orange", "keystore.primary.file_name (not set)"),
            ("prod-default-keystore", "red", "keystore.primary.password (not set)"),
            ("prod-default-keystore", "red", "keystore.primary.key_password (not set)"),
            ("prod-default-keystore", "orange", "keystore.tls.file_name"),
            ("prod-default-keystore", "red", "keystore.tls.password"),
            ("prod-default-keystore", "red", "keystore.tls.key_password"),
            ("prod-default-keystore", "orange", "truststore.password (not set)"),
            ("prod-client-credentials", "red",
             "identity.auth_framework.endpoint.app_password (not set)"),
            ("prod-client-credentials", "red", "account_recovery.endpoint.auth.hash (not set)"),
            ("prod-datastore", "red", "database.apim_db.url"),
            ("prod-datastore", "red", "database.shared_db.url"),
            ("prod-plain-http", "red", "transport.http.enable (not set)"),
            ("prod-plain-http", "red", "transport.passthru_http.listener.enable (not set)"),
            ("prod-encryption-key", "orange", "encryption.key (not set)"),
            ("prod-tryit", "orange", "system.parameter.tryItFunctionalityDisabled (not set)"),
            # The shipped scripts restriction is a block list
            ("prod-script-access", "orange",
             "synapse_properties.limit_java_class_access_in_scripts.list_type (not set)"),
            ("prod-mediator-access", "orange",
             "synapse_properties.synapse.mediators.access.control.mode (not set)"),
        })
        self.assertEqual({w for _, _, w in self.issues(r, "prod-plaintext-secrets")}, {
            "super_admin.password", "database.apim_db.password", "database.shared_db.password",
            "keystore.tls.password", "keystore.tls.key_password"})  # not the ${...} references
        # A secret in plain text is red: anyone with the file, a backup or a copy has it
        self.assertEqual({s for _, s, _ in self.issues(r, "prod-plaintext-secrets")}, {"red"})
        self.assertEqual(r.evaluated, APIM_IDS - {"prod-wsdl-secret"})
        # The primary user store is not LDAP: green for what the file shows, and a note
        # that the secondary ones were not seen (the check stays for the user to answer)
        self.assertTrue(any("secondary user stores are saved outside deployment.toml" in n
                            for n in r.notes))
        self.assertTrue(any("url_generation_secret is not set" in n for n in r.notes))

    def test_apim_hardened(self):
        r = self.review(APIM_HARDENED)
        self.assertEqual(r.issues, [])
        self.assertEqual(r.evaluated, APIM_IDS)
        self.assertEqual(r.offset, 10)
        # database.local stays on H2 by design: a note, not a finding
        self.assertTrue(any("database.local" in n for n in r.notes))
        self.assertTrue(any("from API Manager 4.7.0" in n for n in r.notes))

    def test_is_as_shipped(self):
        r = self.review(IS_SHIPPED, "wso2-is")
        found = self.issues(r) - self.issues(r, "prod-plaintext-secrets")
        self.assertEqual(found, {
            ("prod-default-ports", "orange", "server.offset (not set)"),
            # It only sets the first password: orange, not red
            ("prod-default-credentials", "orange", "super_admin.password"),
            ("prod-default-keystore", "orange", "keystore.primary.file_name"),
            ("prod-default-keystore", "red", "keystore.primary.password"),
            ("prod-default-keystore", "red", "keystore.primary.key_password (not set)"),
            ("prod-default-keystore", "orange", "keystore.internal (not set)"),
            ("prod-default-keystore", "orange", "keystore.tls (not set)"),
            ("prod-default-keystore", "orange", "truststore.password"),
            ("prod-client-credentials", "red", "identity.auth_framework.endpoint.app_password"),
            ("prod-client-credentials", "red", "account_recovery.endpoint.auth.hash"),
            ("prod-datastore", "red", "database.identity_db.url"),
            ("prod-datastore", "red", "database.shared_db.url"),
            ("prod-plain-http", "red", "transport.http.enabled (not set)"),
            ("prod-encryption-key", "red", "encryption.key (not set)"),
        })
        self.assertNotIn("prod-sensitive-query", r.evaluated)
        self.assertTrue(any("rejects sensitive query parameters by default from 7.1" in n
                            for n in r.notes))

    def test_is_hardened(self):
        r = self.review(IS_HARDENED, "wso2-is")
        self.assertEqual(r.issues, [])
        self.assertEqual(r.evaluated, IS_IDS)
        self.assertEqual(r.offset, 1)

    def test_every_finding_a_rule_set_reaches_is_verified_by_a_check(self):
        kb = ProdKB.load(dirs=[BUILTIN_DIR])
        for pid, shipped, hardened in (("wso2-apim", APIM_SHIPPED, APIM_HARDENED),
                                       ("wso2-is", IS_SHIPPED, IS_HARDENED)):
            with self.subTest(pid):
                rules = kb.prod_profile(pid).config_rules
                reached = set()
                for text in (shipped, hardened):
                    r = self.review(text, rules)
                    reached |= r.evaluated
                verified = {f for c in kb.prod_checks(pid) for f in c.verified_by}
                self.assertLessEqual(reached, PROD_FINDING_IDS)
                self.assertLessEqual(reached, verified)


class SecretsTests(ReviewTestCase):
    def test_no_value_from_the_file_reaches_the_result(self):
        # Every value is a distinct marker; none may appear in what the review returns,
        # whatever rule looks at it.
        text = textwrap.dedent("""
            [server]
            offset = "SENTINEL-OFFSET"

            [super_admin]
            username = "SENTINEL-01"
            password = "<![CDATA[SENTINEL-02]]>"

            [user_store]
            type = "read_write_ldap_unique_id"
            connection_url = "ldap://SENTINEL-03:389"
            connection_password = "SENTINEL-04"

            [database.apim_db]
            url = "jdbc:mysql://SENTINEL-05/db?useSSL=false&password=SENTINEL-06"
            username = "root"
            password = "SENTINEL-07"

            [database.shared_db]
            url = "jdbc:postgresql://SENTINEL-08/db"
            username = "SENTINEL-09"
            password = "SENTINEL-10"

            [[datasource]]
            id = "SENTINEL-11"
            url = "jdbc:h2:./SENTINEL-12"
            password = "SENTINEL-13"

            [keystore.primary]
            file_name = "SENTINEL-14.jks"
            password = "SENTINEL-15"

            [identity.auth_framework.endpoint]
            app_password = "SENTINEL-16"

            [account_recovery.endpoint.auth]
            hash = "SENTINEL-17"

            [encryption]
            key = "SENTINEL-18"

            [apim.devportal]
            url_generation_secret = "SENTINEL-19"

            [apim.ai]
            key = "SENTINEL-20"
            token = "SENTINEL-21"

            [secrets]
            admin_password = "[SENTINEL-22]"
            other = "SENTINEL-23"
            #old_password = "SENTINEL-24"
            # legacy.token = 'SENTINEL-25'
            """)
        for rules in configreview.RULE_SETS:
            with self.subTest(rules):
                r = self.review(text, rules)
                self.assertIsNone(r.error)
                self.assertTrue(r.issues)
                self.assertNotIn("SENTINEL", repr(r))

    def test_errors_do_not_quote_the_file(self):
        cases = {
            "broken.toml": ('[super_admin]\npassword = "SENTINEL-30\n', "not valid TOML"),
            "repeated.toml": ('[a]\nx = "SENTINEL-31"\n[a]\ny = "SENTINEL-32"\n', "line 3"),
        }
        for name, (text, expected) in cases.items():
            with self.subTest(name):
                r = self.review(text, name=name)
                self.assertIn(expected, r.error)
                self.assertNotIn("SENTINEL", repr(r))
                self.assertEqual(r.issues, [])
                self.assertEqual(r.evaluated, set())
        path = self.dir / "latin1.toml"
        path.write_bytes(b'[super_admin]\npassword = "S\xe9NTINEL"\n')
        r = review(path, "wso2-apim")
        self.assertEqual(r.error, "not UTF-8 text (byte 27)")

    def test_secure_vault_table(self):
        r = self.review("""
            [super_admin]
            password = "$secret{admin_password}"
            [secrets]
            admin_password = "[not yet encrypted]"
            keystore_password = "SGVsbG8gZW5jcnlwdGVk"
            """)
        self.assertEqual(self.issues(r, "prod-plaintext-secrets"),
                         {("prod-plaintext-secrets", "red", "secrets.admin_password")})

    def test_references_and_non_secrets_are_not_plain_text_secrets(self):
        r = self.review("""
            [a]
            password = "$env{A}"
            secret = "$sys{b}"
            key_password = "$ref{keystore.tls.password}"
            token = "${admin.token}"
            consumer_key = "abc"
            public_key = "abc"
            key_manager = "abc"
            hash = "abc"
            empty_password = ""
            password_hash = "abc"
            [b]
            api_key = "abc"
            """)
        self.assertEqual({w for _, _, w in self.issues(r, "prod-plaintext-secrets")}, {"b.api_key"})

    def test_secret_names(self):
        """The last part of the name, whatever its case, _ and -."""
        for key in ("a.password", "a.db_passwd", "a.pwd", "a.key-passphrase", "a.client_secret",
                    "a.refresh_token", "a.apikey", "a.moesifKey", "a.credential",
                    "a.aws_credentials", "a.connectionString", "a.connection_string",
                    "a.basic_authorization", "a.PASSWORD"):
            with self.subTest(key):
                self.assertTrue(configreview.is_secret_name(key))
        for key in ("a.password_hash", "a.passwordHash", "a.consumer_key", "a.consumerKey",
                    "a.public_key", "a.key_manager", "a.keystore", "a.password.enabled",
                    "a.auth_header", "a.username"):
            with self.subTest(key):
                self.assertFalse(configreview.is_secret_name(key))


class CommentedSecretsTests(ReviewTestCase):
    def found(self, text: str, rules: str = "wso2-apim") -> set[tuple[str, str]]:
        r = self.review(text, rules)
        self.assertIsNone(r.error)
        self.assertIn("prod-commented-secrets", r.evaluated)
        return {(i.severity, i.where) for i in r.issues_for("prod-commented-secrets")}

    def test_secrets_in_commented_out_lines(self):
        found = self.found("""
            [apim.ai.embedding_provider.properties]
            #apikey = "abc123"
              ## persistent_notifier.password = 'abc123'
            # "quoted.key" . 'last_token' = "abc123"
            #[keystore.internal]
            #password = "abc123"
            #connectionString = "Server=db;Password=abc123"
            """)
        self.assertEqual(found, {
            ("red", "line 3: apikey"),
            ("red", "line 4: persistent_notifier.password"),
            ("red", "line 5: quoted.key.last_token"),
            # under a commented-out table: the key as written, with its line
            ("red", "line 7: password"),
            ("red", "line 8: connectionString"),
        })
        r = self.review("#apikey = 'abc123'\n")
        [i] = r.issues_for("prod-commented-secrets")
        self.assertEqual(i.what, "a secret in a commented-out line")

    def test_what_is_not_a_secret_or_not_one_of_yours(self):
        found = self.found("""
            #password = ""
            #password = "   "
            #password = "$secret{admin_password}"
            #key_password = "$ref{keystore.primary.key_password}"
            #token = "$env{TOKEN}"
            #secret = "${admin.secret}"
            #password = "<password>"
            #password = "changeme"
            #password= "xxxx"
            #password = "XXX"
            #password_hash = "abc123"
            #consumer_key = "abc123"
            #username = "abc123"
            #enable_password = true
            #retries_token = 3
            #password = $secret{x}
            # The admin password = "abc123" is not an assignment
            password_x = 1
            """)
        self.assertEqual(found, set())

    def test_shipped_example_values_are_orange(self):
        found = self.found("""
            #password =  "wso2carbon"
            #service_password = "admin"
            #persistent_notifier.password = "root"
            #password = "APIM+123"
            #password = "<![CDATA[wso2carbon]]>"
            #password = "<![CDATA[abc123]]>"
            """)
        self.assertEqual(found, {
            ("orange", "line 2: password"), ("orange", "line 3: service_password"),
            ("orange", "line 4: persistent_notifier.password"), ("orange", "line 5: password"),
            ("orange", "line 6: password"),
            # a CDATA wrapper is not a placeholder
            ("red", "line 7: password"),
        })

    def test_live_lines_and_trailing_comments_are_not_this_finding(self):
        found = self.found("""
            [a]
            password = "$secret{p}"  # was "abc123"
            name = "x" #password = "abc123"
            """)
        self.assertEqual(found, set())

    def test_line_numbers_are_those_an_editor_shows(self):
        """CRLF line ends, and a line separator (U+2028) in a comment, which TOML
        allows and str.splitlines would count as a line break."""
        path = self.dir / "crlf.toml"
        path.write_bytes('[a]\r\n# note \u2028 here\r\n\r\n#apikey = "abc123"\r\n'
                         .encode("utf-8"))
        r = review(path, "wso2-apim")
        self.assertIsNone(r.error)
        self.assertEqual({i.where for i in r.issues_for("prod-commented-secrets")},
                         {"line 4: apikey"})

    def test_lines_inside_multi_line_strings_are_text(self):
        found = self.found("""
            [a]
            note = \"\"\"
            # password = "abc123"
            says \\\"\"\" still open
            \"\"\"
            other = '''
            #token = "abc123"
            '''
            one_line = "# secret = 'abc123'"
            #apikey = "abc123"
            """)
        self.assertEqual(found, {("red", "line 11: apikey")})

    def test_secure_vault_table(self):
        """Under [secrets], live or commented out, a value is the cipher tool's output
        unless it is in [brackets], whatever the key's name."""
        found = self.found("""
            [secrets]
            admin_password = "a2V5"
            #old_admin_password = "kXy7RVa3EncryptedBase64=="
            #admin = "[abc123]"
            #keystore_password = "[wso2carbon]"
            #empty = "[ ]"
            #[secrets]
            #other = "kXy7RVa3EncryptedBase64=="
            #[keystore.internal]
            #password = "abc123"
            [ "a" . b ]
            #key_password = "[abc123]"
            """)
        self.assertEqual(found, {
            ("red", "line 5: admin"),
            ("orange", "line 6: keystore_password"),
            ("red", "line 11: password"),
            # out of [secrets]: brackets do not make it encrypted
            ("red", "line 13: key_password"),
        })

    def test_long_lines_do_not_stall_the_review(self):
        """Valid TOML comments built to make a pattern backtrack: the review stays
        linear. 100,000 characters took hours with the earlier header pattern."""
        n = 100_000
        text = "\n".join([
            "#[" + " " * n + "x",
            "#[[" + " " * n,
            "# " + " . ".join(["a"] * (n // 4)),
            "#a = '" + " " * n,
            '#a = "' + "\\\\" * (n // 2),
            "# password = \"" + "x" * n + "\"",
            "#\t[ secrets\t]",
            "#apikey = 'abc123'",
        ]) + "\n"
        started = time.perf_counter()
        found = self.found(text)
        self.assertLess(time.perf_counter() - started, 5)
        # the tab-spaced header names [secrets]: the key there is ciphertext
        self.assertEqual(found, set())

    def test_a_shipped_template_has_only_orange_examples(self):
        """The commented-out examples of the shipped templates: references, empty values,
        placeholders and public example values (excerpts of wso2/product-apim and
        wso2/product-is)."""
        found = self.found("""
            #[keystore.tls]
            #file_name =  "wso2carbon.jks"
            #password =  "wso2carbon"
            #key_password =  "wso2carbon"
            #[apim.key_manager]
            #password = "$ref{super_admin.password}"
            #[apim.notification]
            #password = "APIM+123"
            #persistent_notifier.password = "root"
            #service_password = "admin"
            #[output_adapter.email]
            #password= "xxxx"
            #site_key = ""
            #secret_key = ""
            """)
        self.assertEqual({s for s, _ in found}, {"orange"})
        self.assertEqual(len(found), 5)


class RuleTests(ReviewTestCase):
    def test_nested_and_quoted_dotted_keys_are_the_same(self):
        quoted = self.review(APIM_HARDENED)
        nested = self.review(APIM_HARDENED.replace(
            "'limit_java_class_access_in_scripts.list_type' = \"ALLOW_LIST\"",
            "limit_java_class_access_in_scripts.list_type = \"ALLOW_LIST\""))
        self.assertEqual(quoted.issues, nested.issues, [])
        self.assertEqual(flatten({"a": {"b.c": 1, "d": {"e": 2}}, "f": [{"g": 3}, {"g": 4}]}),
                         {"a.b.c": 1, "a.d.e": 2, "f[0].g": 3, "f[1].g": 4})

    def test_keystore_with_shipped_name_but_own_password_is_orange_only(self):
        r = self.review(APIM_HARDENED.replace('file_name = "apim-tls.jks"',
                                              'file_name = "repository/resources/security/wso2carbon.jks"'))
        self.assertEqual(self.issues(r), {("prod-default-keystore", "orange", "keystore.tls.file_name")})
        self.assertIn("network check reads the TLS certificate", r.issues[0].what)

    def test_tls_keystore_that_refers_to_the_primary_is_reported_once(self):
        r = self.review("""
            [keystore.tls]
            file_name = "$ref{keystore.primary.file_name}"
            password = "$ref{keystore.primary.password}"
            key_password = "$ref{keystore.primary.key_password}"
            """)
        wheres = [i.where for i in r.issues_for("prod-default-keystore")]
        self.assertEqual(len(wheres), len(set(wheres)))
        self.assertNotIn("keystore.tls.password", wheres)

    def test_admin_password_in_cdata(self):
        r = self.review('[super_admin]\npassword = "<![CDATA[admin]]>"\n')
        self.assertIn(("prod-default-credentials", "red", "super_admin.password"), self.issues(r))
        r = self.review('[server]\nhostname = "x"\n')
        self.assertNotIn("prod-default-credentials", r.evaluated)

    def test_client_hash_of_the_shipped_password(self):
        self.assertEqual(SHIPPED_APP_HASH,
                         "66cd9688a2ae068244ea01e70f0e230f5623b7fa4cdecb65070a09ec06452262")
        r = self.review(APIM_HARDENED.replace("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
                                              SHIPPED_APP_HASH.upper()))
        self.assertEqual(self.issues(r), {("prod-client-credentials", "red",
                                           "account_recovery.endpoint.auth.hash")})

    def test_datastores(self):
        r = self.review(APIM_HARDENED.replace("?sslmode=verify-full", "")
                        .replace("sslMode=VERIFY_IDENTITY", "useSSL=false")
                        .replace('username = "apim_user"', 'username = "postgres"')
                        .replace("ldaps://ldap.example.com:636", "ldap://ldap.example.com:389")
                        + '\n[[datasource]]\nid = "x"\nurl = "jdbc:h2:./x"\n')
        self.assertEqual(self.issues(r), {
            ("prod-datastore", "orange", "database.apim_db.url"),       # no TLS setting
            ("prod-datastore", "orange", "database.apim_db.username"),  # administrative account
            ("prod-datastore", "orange", "database.shared_db.url"),     # TLS turned off
            ("prod-datastore", "orange", "user_store.connection_url"),  # ldap://
        })
        self.assertTrue(any("datasource[0]" in n for n in r.notes))

    def test_jdbc_tls(self):
        cases = {
            "jdbc:mysql://h/db?usessl=true": True,
            "jdbc:mysql://h/db?sslmode=disabled": False,
            "jdbc:mariadb://h/db": None,
            "jdbc:postgresql://h/db?ssl=true": True,
            "jdbc:postgresql://h/db?sslmode=disable": False,
            "jdbc:sqlserver://h;encrypt=false": False,
            "jdbc:sqlserver://h;databasename=x": None,
            "jdbc:oracle:thin:@tcps://h:2484/s": True,
            "jdbc:oracle:thin:@h:1521/s": None,
            "jdbc:db2://h:50001/db:sslconnection=true;": True,
            "jdbc:other://h": None,
        }
        for url, expected in cases.items():
            with self.subTest(url):
                self.assertIs(jdbc_tls(url), expected)

    def test_read_write_ldap(self):
        r = self.review(APIM_HARDENED.replace("read_only_ldap_unique_id", "active_directory_unique_id"))
        self.assertEqual(self.issues(r), {("prod-userstore-read-only", "orange", "user_store.type")})

    def test_offset(self):
        self.assertEqual(self.review('[server]\noffset = "3"\n').offset, 3)
        r = self.review('[server]\noffset = "three"\n')
        self.assertIsNone(r.offset)
        self.assertNotIn("prod-default-ports", r.evaluated)
        r = self.review('[server]\noffset = 0\n')
        self.assertIn(("prod-default-ports", "orange", "server.offset"), self.issues(r))

    def test_script_and_mediator_block_lists(self):
        r = self.review(APIM_HARDENED.replace('"ALLOW_LIST"', '"BLOCK_LIST"'))
        self.assertEqual({f for f, _, _ in self.issues(r)},
                         {"prod-script-access", "prod-mediator-access"})
        r = self.review(APIM_HARDENED.replace(
            "'limit_java_native_object_access_in_scripts.enable' = true", ""))
        self.assertEqual(r.issues, [])
        self.assertTrue(any("native objects" in n for n in r.notes))

    def test_short_plain_wsdl_secret(self):
        r = self.review(APIM_HARDENED.replace('"$secret{url_generation_secret}"', '"short"'))
        self.assertIn(("prod-wsdl-secret", "orange", "apim.devportal.url_generation_secret"),
                      self.issues(r))

    def test_is_sensitive_query_and_encryption_key(self):
        r = self.review(IS_HARDENED.replace('"username", "password", ', '"username", ')
                        .replace('"$secret{encryption_key}"', f'"{IS_SHIPPED_ENCRYPTION_KEY.lower()}"')
                        + "\n[request_parameters]\nallow_sensitive_data_in_url = true\n", "wso2-is")
        found = {(f, s, w) for f, s, w in self.issues(r) if f != "prod-plaintext-secrets"}
        self.assertEqual(found, {
            ("prod-sensitive-query", "orange", "oauth.restricted_query_parameters"),
            ("prod-sensitive-query", "orange", "request_parameters.allow_sensitive_data_in_url"),
            ("prod-encryption-key", "red", "encryption.key"),
        })
        [restricted] = [i for i in r.issues_for("prod-sensitive-query")
                        if i.where == "oauth.restricted_query_parameters"]
        self.assertEqual(restricted.what, "does not reject password in query strings")

    def test_key_names_from_the_file_are_cleaned(self):
        r = self.review('[x]\n"pass\\u001bword" = "1"\n"a\\u001b_password" = "1"\n')
        self.assertEqual({w for _, _, w in self.issues(r, "prod-plaintext-secrets")},
                         {"x.a\\x1b_password"})
        self.assertTrue(all(i.where.isprintable() for i in r.issues))

    def test_unreadable_and_oversized_files(self):
        r = review(self.dir / "missing.toml", "wso2-apim")
        self.assertIn("cannot read the file", r.error)
        with mock.patch.object(configreview, "MAX_FILE_SIZE", 10):
            r = self.review(APIM_SHIPPED)
        self.assertIn("not a deployment.toml", r.error)
        r = self.review(APIM_SHIPPED)
        self.assertIsNotNone(r.modified)


if __name__ == "__main__":
    unittest.main()
