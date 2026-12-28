"""Offline review of a copied WSO2 deployment.toml.

The user copies the file off the server (scp, kubectl, helm template); prodscan reads
the copy and never runs anything on the server. The file holds passwords: a review
reports key paths, never a value. Values are compared with the product's published
defaults (the ones in its repository/resources/conf/default.json), which are public.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from tlsscan.text import clean_server_text

MAX_FILE_SIZE = 4 * 1024 * 1024

# Values that point elsewhere instead of holding the secret: Secure Vault aliases,
# environment variables, system properties, and references to other keys.
REFERENCE_PREFIXES = ("$secret{", "$env{", "$sys{", "$ref{", "${")

# The shipped values (default.json of API Manager 4.6.0 and Identity Server 7.2.0)
SHIPPED_KEYSTORE_PASSWORD = "wso2carbon"
SHIPPED_ADMIN_PASSWORD = "admin"
SHIPPED_APP_PASSWORD = "dashboard"
SHIPPED_APP_HASH = hashlib.sha256(SHIPPED_APP_PASSWORD.encode()).hexdigest()
IS_SHIPPED_ENCRYPTION_KEY = "03BAFEB27A8E871CAD83C5CD4E771DAB"
IS_SENSITIVE_QUERY_PARAMETERS = ("username", "password", "client_secret")

# Last key segments that hold a secret, and a few that look like one but do not
_SECRET_KEY_RE = re.compile(r"(?:^|[_.-])(?:password|secret|key|token)$", re.IGNORECASE)
_NOT_SECRET_KEYS = {"consumer_key", "public_key"}

# A JDBC URL's TLS setting, by driver: True on, False off, None not set
_JDBC_TLS = (
    (("jdbc:mysql:", "jdbc:mariadb:"),
     re.compile(r"[?&;](?:usessl|requiressl|sslmode)=([^&;]*)", re.IGNORECASE),
     lambda v: v.lower() in ("true", "required", "verify_ca", "verify_identity", "trust")),
    (("jdbc:postgresql:",),
     re.compile(r"[?&](?:ssl|sslmode)=([^&]*)", re.IGNORECASE),
     lambda v: v.lower() in ("true", "require", "verify-ca", "verify-full")),
    (("jdbc:sqlserver:",),
     re.compile(r";encrypt=([^;]*)", re.IGNORECASE),
     lambda v: v.lower() in ("true", "strict", "mandatory")),
    (("jdbc:db2:",),
     re.compile(r"[:;]sslconnection=([^;]*)", re.IGNORECASE),
     lambda v: v.lower() == "true"),
)
_PRIVILEGED_DB_USERS = {"root", "sa", "postgres", "sys", "system"}


@dataclass(frozen=True)
class ConfigIssue:
    finding: str        # a prod-* finding id
    severity: str       # red | orange
    where: str          # key paths in the file, cleaned; never a value
    what: str


@dataclass
class ConfigReview:
    path: str
    rules: str                      # the rule set, e.g. "wso2-apim"
    modified: datetime | None = None
    offset: int | None = None       # [server] offset, for the network probes
    evaluated: set[str] = field(default_factory=set)       # ids with a verdict
    not_applicable: set[str] = field(default_factory=set)  # ids the file shows do not apply
    issues: list[ConfigIssue] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str | None = None        # the file could not be read

    def issue(self, finding: str, severity: str, where: str, what: str) -> None:
        self.evaluated.add(finding)
        self.issues.append(ConfigIssue(finding, severity, where, what))

    def issues_for(self, finding: str) -> list[ConfigIssue]:
        return [i for i in self.issues if i.finding == finding]


# --- reading -------------------------------------------------------------------------


def flatten(table: dict, prefix: str = "") -> dict[str, object]:
    """Every value of a parsed TOML document by its dotted key path. Quoted keys with
    dots ('a.b' = 1) and nested tables (a.b = 1) give the same path, as WSO2's own
    configuration reader treats them alike; arrays of tables are numbered: x[0].y."""
    out: dict[str, object] = {}
    for k, v in table.items():
        path = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            out.update(flatten(v, path))
        elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            for i, item in enumerate(v):
                out.update(flatten(item, f"{path}[{i}]"))
        else:
            out[path] = v
    return out


def is_reference(value: object) -> bool:
    return isinstance(value, str) and value.strip().startswith(REFERENCE_PREFIXES)


def plain(value: object) -> object:
    """A value without the CDATA wrapper the docs use for special characters."""
    if isinstance(value, str):
        s = value.strip()
        if s.startswith("<![CDATA[") and s.endswith("]]>"):
            return s[9:-3]
    return value


def where(key: str) -> str:
    """A key path for a report: cleaned, as it comes from the user's file."""
    return clean_server_text(key)


def is_false(value: object) -> bool:
    return value is False or (isinstance(value, str) and value.strip().lower() == "false")


def is_true(value: object) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


class Config:
    """A flattened deployment.toml with the product's defaults behind it."""

    def __init__(self, flat: dict[str, object], defaults: dict[str, object]):
        self.flat = flat
        self.defaults = defaults

    def get(self, key: str) -> object:
        return self.flat.get(key)

    def has(self, key: str) -> bool:
        return key in self.flat

    def resolve(self, key: str) -> tuple[object, str | None]:
        """The value in effect for `key`: the file's, else the default; a value that
        is exactly $ref{other} is followed. Returns the value and the key of the file
        that holds it at the end of the chain (None: a default)."""
        set_by = None
        for _ in range(5):
            if key in self.flat:
                value, set_by = self.flat[key], key
            else:
                value, set_by = self.defaults.get(key), None
            m = re.fullmatch(r"\$ref\{([^}]+)\}", value) if isinstance(value, str) else None
            if not m:
                return value, set_by
            key = m.group(1)
        return None, set_by

    def keys_under(self, prefix: str) -> list[str]:
        return [k for k in self.flat if k.startswith(prefix)]


# --- rules ---------------------------------------------------------------------------


Rule = Callable[[Config, "RuleSet", ConfigReview], None]


@dataclass(frozen=True)
class RuleSet:
    name: str
    product: str
    rules: tuple[Rule, ...]
    defaults: dict[str, object]
    keystores: tuple[str, ...]          # keystores the product uses, primary first
    distinct_keystores: bool            # the guideline asks for one keystore per use
    production_dbs: tuple[str, ...]     # [database.*] tables the docs say to move off H2
    http_switches: tuple[tuple[str, str, str], ...]  # key, what it serves, note
    admin_default_severity: str
    admin_default_text: str
    encryption_missing: tuple[str, str] | None  # severity, text; None: not reviewed


def rule_offset(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    raw = cfg.get("server.offset")
    offset = None
    if isinstance(raw, int) and not isinstance(raw, bool):
        offset = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        offset = int(raw)
    elif raw is not None:
        out.notes.append("server.offset is not a number: the port offset was not read")
        return
    out.offset = offset or 0
    out.evaluated.add("prod-default-ports")
    if not offset:
        out.issue("prod-default-ports", "orange",
                  "server.offset" if raw is not None else "server.offset (not set)",
                  "no port offset: the server listens on its default ports")


def rule_admin(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    password = cfg.get("super_admin.password")
    if password is None:
        out.notes.append("super_admin.password is not set: the file says nothing about "
                         "the administrator's password")
        return
    out.evaluated.add("prod-default-credentials")
    if plain(password) == SHIPPED_ADMIN_PASSWORD:
        out.issue("prod-default-credentials", rs.admin_default_severity,
                  "super_admin.password", rs.admin_default_text)


def rule_keystores(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    out.evaluated.add("prod-default-keystore")
    seen: set[tuple[object, ...]] = set()
    for ks in rs.keystores:
        label = _KEYSTORE_LABELS.get(ks, ks)
        base = f"keystore.{ks}"
        name, name_key = cfg.resolve(f"{base}.file_name")
        own = name_key == f"{base}.file_name"
        shipped_file = name_key is None or (
            isinstance(name, str) and _file_name(name).lower().startswith("wso2carbon."))
        if ks != rs.keystores[0] and not own:
            if rs.distinct_keystores:
                out.issue("prod-default-keystore", "orange", f"{base} (not set)",
                          f"no {label} keystore: the {rs.keystores[0]} one is used for it; "
                          "the guideline asks for a separate keystore for each use")
            continue  # the primary keystore's findings cover it
        if shipped_file:
            # A name only: the file may have been replaced with one holding your own key
            out.issue("prod-default-keystore", "orange",
                      where(name_key or f"{base}.file_name (not set)"),
                      f"the {label} keystore has the shipped file name: replace it, or confirm "
                      "that it no longer holds the shipped key, whose private key is public"
                      + (" (the network check reads the TLS certificate)" if ks == "tls" else ""))
        for attr in ("password", "key_password"):
            value, key = cfg.resolve(f"{base}.{attr}")
            if key is None and not shipped_file:
                continue  # your own keystore: a default here says nothing about it
            if plain(value) == SHIPPED_KEYSTORE_PASSWORD and (key, attr) not in seen:
                seen.add((key, attr))
                out.issue("prod-default-keystore", "red", where(key or f"{base}.{attr} (not set)"),
                          f"the {label} keystore's {attr.replace('_', ' ')} is the shipped one")
    value, key = cfg.resolve("truststore.password")
    if plain(value) == SHIPPED_KEYSTORE_PASSWORD:
        out.issue("prod-default-keystore", "orange", where(key or "truststore.password (not set)"),
                  "the truststore password is the shipped one, which is public")


def rule_plaintext_secrets(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    out.evaluated.add("prod-plaintext-secrets")
    for key, value in cfg.flat.items():
        if not isinstance(value, str) or not value.strip():
            continue
        if key.startswith("secrets."):
            # Secure Vault's own table: "[value]" is plain text the cipher tool has
            # not encrypted yet; anything else is the encrypted value.
            if value.strip().startswith("[") and value.strip().endswith("]"):
                out.issue("prod-plaintext-secrets", "red", where(key),
                          "not encrypted yet: run the cipher tool")
            continue
        last = key.rsplit(".", 1)[-1]
        if (_SECRET_KEY_RE.search(last) and last.lower() not in _NOT_SECRET_KEYS
                and not is_reference(value)):
            out.issue("prod-plaintext-secrets", "red", where(key),
                      "a secret in plain text: use a $secret{...} alias (Secure Vault), "
                      "$env{...} or $sys{...}")


def rule_client_credentials(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    out.evaluated.add("prod-client-credentials")
    key = "identity.auth_framework.endpoint.app_password"
    value = cfg.get(key)
    if value is None or plain(value) == SHIPPED_APP_PASSWORD:
        out.issue("prod-client-credentials", "red", key if value is not None else f"{key} (not set)",
                  "the bundled web applications authenticate with the shipped password")
    key = "account_recovery.endpoint.auth.hash"
    value = cfg.get(key)
    if value is None or (isinstance(value, str) and value.strip().lower() == SHIPPED_APP_HASH):
        out.issue("prod-client-credentials", "red", key if value is not None else f"{key} (not set)",
                  "the hash of the shipped password is accepted")


def rule_datastores(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    out.evaluated.add("prod-datastore")
    other_h2: list[str] = []
    for db in rs.production_dbs:
        url, key = cfg.resolve(f"database.{db}.url")
        if url is None or (isinstance(url, str) and url.strip().lower().startswith("jdbc:h2:")):
            out.issue("prod-datastore", "red", where(key or f"database.{db} (not set)"),
                      "the embedded H2 database, which the docs say is for development "
                      "and testing only")
    for key in cfg.flat:
        if not (key.endswith(".url") and key.startswith(("database.", "datasource"))):
            continue
        table = key[:-len(".url")]
        url = cfg.get(key)
        if not isinstance(url, str) or is_reference(url):
            continue
        lowered = url.strip().lower()
        if lowered.startswith("jdbc:h2:"):
            if table.removeprefix("database.") not in rs.production_dbs:
                other_h2.append(where(table))
            continue
        tls = jdbc_tls(lowered)
        if tls is False:
            out.issue("prod-datastore", "orange", where(key), "TLS is turned off in the JDBC URL")
        elif tls is None and lowered.startswith("jdbc:"):
            out.issue("prod-datastore", "orange", where(key),
                      "no TLS setting in the JDBC URL: some drivers then connect without "
                      "TLS (check your driver's default)")
        user = plain(cfg.get(f"{table}.username"))
        if isinstance(user, str) and user.strip().lower() in _PRIVILEGED_DB_USERS:
            out.issue("prod-datastore", "orange", where(f"{table}.username"),
                      "the database's administrative account: use one that cannot "
                      "change the schema")
    url = cfg.get("user_store.connection_url")
    if isinstance(url, str) and url.strip().lower().startswith("ldap://"):
        out.issue("prod-datastore", "orange", "user_store.connection_url",
                  "the user store is reached over LDAP without TLS: use ldaps://")
    if other_h2:
        out.notes.append("other tables on the embedded H2 database (not reviewed): "
                         + ", ".join(other_h2))


def jdbc_tls(url: str) -> bool | None:
    """The TLS setting of a JDBC URL, if its driver is one we know: True, False, or
    None when the URL does not say."""
    if url.startswith("jdbc:oracle:"):
        return True if "tcps" in url else None
    for prefixes, pattern, on in _JDBC_TLS:
        if url.startswith(prefixes):
            m = pattern.search(url)
            return None if m is None else on(m.group(1))
    return None


def rule_userstore(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    kind, key = cfg.resolve("user_store.type")
    kind = kind.strip().lower() if isinstance(kind, str) else ""
    if "ldap" not in kind and "active_directory" not in kind:
        out.not_applicable.add("prod-userstore-read-only")
        out.notes.append("the primary user store is not LDAP or Active Directory: the read-only "
                         "check does not apply to it (secondary user stores are configured "
                         "elsewhere and were not reviewed)")
        return
    out.evaluated.add("prod-userstore-read-only")
    if "read_only" not in kind:
        out.issue("prod-userstore-read-only", "orange", where(key or "user_store.type"),
                  "the external user store is connected read-write")


def rule_plain_http(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    out.evaluated.add("prod-plain-http")
    for key, serves, note in rs.http_switches:
        value = cfg.get(key)
        if not is_false(value):
            out.issue("prod-plain-http", "red", key if value is not None else f"{key} (not set)",
                      f"plain HTTP is on for {serves}")
        elif note:
            out.notes.append(note)


def rule_encryption_key(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    if rs.encryption_missing is None:
        return
    out.evaluated.add("prod-encryption-key")
    value = cfg.get("encryption.key")
    if value is None:
        severity, what = rs.encryption_missing
        out.issue("prod-encryption-key", severity, "encryption.key (not set)", what)
    elif isinstance(value, str) and value.strip().upper() == IS_SHIPPED_ENCRYPTION_KEY:
        out.issue("prod-encryption-key", "red", "encryption.key",
                  "the key the product ships with, the same in every installation")


def rule_tryit(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    key = "system.parameter.tryItFunctionalityDisabled"
    out.evaluated.add("prod-tryit")
    if not is_true(cfg.get(key)):
        out.issue("prod-tryit", "orange", key if cfg.has(key) else f"{key} (not set)",
                  "the Try-It tool can call external services through API Manager")


def rule_script_access(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    out.evaluated.add("prod-script-access")
    enable = "synapse_properties.limit_java_class_access_in_scripts.enable"
    list_type = "synapse_properties.limit_java_class_access_in_scripts.list_type"
    value, key = cfg.resolve(enable)
    if not is_true(value):
        out.issue("prod-script-access", "orange", where(key or f"{enable} (not set)"),
                  "scripts can use any Java class")
        return
    value, key = cfg.resolve(list_type)
    if not (isinstance(value, str) and value.strip().upper() == "ALLOW_LIST"):
        out.issue("prod-script-access", "orange", where(key or f"{list_type} (not set)"),
                  "Java classes are restricted with a block list; the guideline recommends "
                  "an allow list")
    native = cfg.get("synapse_properties.limit_java_native_object_access_in_scripts.enable")
    if not is_true(native):
        out.notes.append("scripts' access to Java methods and native objects is not restricted "
                         "(synapse_properties.limit_java_native_object_access_in_scripts.*); "
                         "the guideline recommends an allow list for it too")


def rule_mediator_access(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    out.evaluated.add("prod-mediator-access")
    key = "synapse_properties.synapse.mediators.access.control.mode"
    value = cfg.get(key)
    if not (isinstance(value, str) and value.strip().upper() == "ALLOW_LIST"):
        out.issue("prod-mediator-access", "orange", key if value is not None else f"{key} (not set)",
                  "API policies can use every mediator; the guideline recommends an allow list"
                  if value is None else
                  "mediators are restricted with a block list; the guideline recommends an "
                  "allow list")


def rule_wsdl_secret(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    key = "apim.devportal.url_generation_secret"
    value = cfg.get(key)
    if value is None:
        out.notes.append(f"{key} is not set: it is needed only if SOAP APIs' WSDL URLs from "
                         "the Developer Portal are used")
        return
    out.evaluated.add("prod-wsdl-secret")
    if isinstance(value, str) and not is_reference(value) and len(plain(value)) < 32:
        out.issue("prod-wsdl-secret", "orange", key,
                  "shorter than the 32 characters the guideline recommends")


def rule_sensitive_query(cfg: Config, rs: RuleSet, out: ConfigReview) -> None:
    allow = cfg.get("request_parameters.allow_sensitive_data_in_url")
    restricted = cfg.get("oauth.restricted_query_parameters")
    if allow is None and restricted is None:
        out.notes.append("neither oauth.restricted_query_parameters nor request_parameters."
                         "allow_sensitive_data_in_url is set: Identity Server rejects "
                         "sensitive query parameters by default from 7.1, not on 7.0")
        return
    out.evaluated.add("prod-sensitive-query")
    if is_true(allow):
        out.issue("prod-sensitive-query", "orange", "request_parameters.allow_sensitive_data_in_url",
                  "credentials are accepted in query strings, where access logs record them")
    if isinstance(restricted, list):
        missing = [p for p in IS_SENSITIVE_QUERY_PARAMETERS
                   if p not in {str(x).strip().lower() for x in restricted}]
        if missing:
            out.issue("prod-sensitive-query", "orange", "oauth.restricted_query_parameters",
                      "does not reject " + ", ".join(missing) + " in query strings")


_KEYSTORE_LABELS = {"tls": "TLS"}


def _file_name(path: str) -> str:
    return re.split(r"[\\/]", path.strip())[-1]


_COMMON_RULES: tuple[Rule, ...] = (
    rule_offset, rule_admin, rule_keystores, rule_plaintext_secrets, rule_client_credentials,
    rule_datastores, rule_userstore, rule_plain_http, rule_encryption_key)

_KEYSTORE_DEFAULTS = {
    "keystore.primary.password": SHIPPED_KEYSTORE_PASSWORD,
    "keystore.primary.key_password": SHIPPED_KEYSTORE_PASSWORD,
    "truststore.password": SHIPPED_KEYSTORE_PASSWORD,
    **{f"keystore.{ks}.{attr}": f"$ref{{keystore.primary.{attr}}}"
       for ks in ("tls", "internal") for attr in ("file_name", "password", "key_password")},
}

RULE_SETS: dict[str, RuleSet] = {
    "wso2-apim": RuleSet(
        name="wso2-apim", product="WSO2 API Manager",
        rules=_COMMON_RULES + (rule_tryit, rule_script_access, rule_mediator_access,
                               rule_wsdl_secret),
        defaults={**_KEYSTORE_DEFAULTS,
                  "keystore.primary.file_name": "wso2carbon.jks",
                  "user_store.type": "database",
                  "synapse_properties.limit_java_class_access_in_scripts.enable": True,
                  "synapse_properties.limit_java_class_access_in_scripts.list_type": "BLOCK_LIST"},
        keystores=("primary", "tls"),
        distinct_keystores=False,
        production_dbs=("apim_db", "shared_db"),
        http_switches=(
            ("transport.http.enable", "the servlet transport (consoles, portals, REST APIs)",
             "transport.http.enable = false is honoured from API Manager 4.7.0; on earlier "
             "versions the servlet HTTP port stays open: the network check shows which"),
            ("transport.passthru_http.listener.enable", "the API Gateway (PassThrough)", ""),
        ),
        admin_default_severity="red",
        admin_default_text="the shipped administrator password",
        encryption_missing=("orange", "no symmetric encryption key: from 4.7.0 each node "
                                      "generates its own at startup, which breaks clusters"),
    ),
    "wso2-is": RuleSet(
        name="wso2-is", product="WSO2 Identity Server",
        rules=_COMMON_RULES + (rule_sensitive_query,),
        defaults={**_KEYSTORE_DEFAULTS,
                  "keystore.primary.file_name": "wso2carbon.p12",
                  "user_store.type": "database_unique_id"},
        keystores=("primary", "internal", "tls"),
        distinct_keystores=True,
        production_dbs=("identity_db", "shared_db"),
        http_switches=(("transport.http.enabled", "the servlet transport", ""),),
        admin_default_severity="orange",
        admin_default_text="the shipped administrator password; it sets the password only "
                           "when the account is created, so the account may have another "
                           "one now (--try-default-credentials tells)",
        encryption_missing=("red", "no symmetric encryption key: the product then uses the "
                                   "key it ships with, the same in every installation"),
    ),
}


# --- entry point -----------------------------------------------------------------------


def review(path: str | Path, rules: str) -> ConfigReview:
    """Review a copy of deployment.toml with the named rule set (RULE_SETS)."""
    rs = RULE_SETS[rules]
    p = Path(path)
    out = ConfigReview(path=str(p), rules=rules)
    try:
        st = p.stat()
        if st.st_size > MAX_FILE_SIZE:
            out.error = f"larger than {MAX_FILE_SIZE // (1024 * 1024)} MiB: not a deployment.toml"
            return out
        out.modified = datetime.fromtimestamp(st.st_mtime, UTC)
        with p.open("rb") as f:
            doc = tomllib.load(f)
    except OSError as e:
        out.error = f"cannot read the file: {clean_server_text(e.strerror or str(e))}"
        return out
    except tomllib.TOMLDecodeError as e:
        # tomllib's messages name the position, not the text found there
        out.error = f"not valid TOML: {clean_server_text(str(e))}"
        return out
    except UnicodeDecodeError as e:
        # Its message quotes the byte: give the position only
        out.error = f"not UTF-8 text (byte {e.start})"
        return out
    cfg = Config(flatten(doc), rs.defaults)
    for rule in rs.rules:
        rule(cfg, rs, out)
    return out
