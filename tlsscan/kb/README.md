# tlsscan knowledge base

This folder holds the product "encyclopedia": per-product instructions that `tlsscan --product <id>` adds to a report. Each red or orange finding links to the steps that fix it on that product, with a config snippet and the documentation page the steps come from.

Built in: `wso2-apim`, `wso2-is`, `wso2-integrator-ballerina`, `nginx`, `apache-httpd`, `python`, and the shared stacks `java-jsse` and `wso2-carbon`.

A product file can also hold a **production-setup catalogue**: the vendor's production security guidelines as a list of checks, and what the network probes of the `prod-setup` test look at. See [Production setup](#production-setup) below. The built-in WSO2 API Manager and Identity Server files have one.

## Adding a product

1. Read the product's documentation on TLS: protocols, cipher suites, key exchange groups / post-quantum, DH parameters, and where the server certificate, its intermediates and its private key are configured.
2. Create `<product-id>.toml` (format below). Write one fix per config change, and list in `findings` every finding that change resolves.
3. Run `tlsscan --kb <your-dir> --check-kb`. It reports format errors and which findings have no fix yet.
4. Scan a real instance with `--product <id>`, apply the suggested snippet, and rescan. The findings it targets should turn green.

### Where files can live

Later locations override earlier ones by product id, so an organisation can correct or extend a built-in entry without forking it.

1. `tlsscan/kb/` (built in)
2. `~/.config/tlsscan/kb/`
3. every directory in `$TLSSCAN_KB` (separated by `:` on macOS/Linux, `;` on Windows)
4. every `--kb DIR` on the command line

Subfolders are searched too. A shared internal repository works well: clone it anywhere and point `TLSSCAN_KB` at it.

## File format

```toml
[product]
id = "nexus"                       # lowercase, used with --product
name = "Sonatype Nexus Repository"
versions = "3.x"                   # free text, shown in reports
extends = ["java-jsse"]            # optional: inherit fixes from other files
reviewed = "2026-12-23"            # when you last checked the entries against the docs
kind = "product"                   # or "stack" for shared runtime files like java-jsse
docs = ["https://help.sonatype.com/..."]

[[components]]                     # optional: parts of the product with their own TLS settings
id = "ui"
name = "Web UI and REST API (Jetty)"
ports = [8443]                     # used to pick the component from the scanned port

[[fixes]]
id = "nexus-jetty-tls"             # unique within the file
findings = ["legacy-protocols", "tls12", "tls13", "insecure-ciphers", "cbc"]
title = "Allow only TLS 1.2/1.3 and AEAD suites in jetty-https.xml"
component = "ui"                   # optional; omit if it applies to every component
applies_to = "3.40 and later"      # optional version note
file = "<NEXUS_HOME>/etc/jetty/jetty-https.xml"
steps = "What to do, in plain words, including the restart."
snippet = '''
...the exact config to paste...
'''
lang = "xml"                       # hint for readers: toml, xml, properties, shell, nginx...
source = "https://..."             # required: the doc page the fix comes from
notes = "Caveats, version differences, anything not stated in the docs."
```

A fix needs `id`, `title`, `findings`, `source`, and at least one of `steps` or `snippet`. Unknown keys are reported as errors, so typos don't go unnoticed.

### Finding ids

| id | Raised when |
|---|---|
| `legacy-protocols` | SSL 3.0, TLS 1.0 or TLS 1.1 accepted |
| `tls12` | neither TLS 1.2 nor TLS 1.3 accepted |
| `tls13` | TLS 1.3 not supported |
| `renegotiation` | the TLS 1.2 (or older) ServerHello has no renegotiation_info: no RFC 5746 secure renegotiation |
| `compression` | the server compresses TLS records (CRIME) |
| `insecure-ciphers` | NULL, anonymous, EXPORT, RC4 or DES suites |
| `3des` | 3DES suites (Sweet32) |
| `forward-secrecy` | static RSA/DH key exchange suites |
| `cbc` | CBC suites in TLS 1.2 |
| `server-order` | a client can end up with a weak suite although a strong one is available |
| `dh-params` | DHE prime under 2048 bits |
| `mozilla-intermediate` | strong suites or groups that Mozilla Intermediate 6.0 leaves out: DHE suites, ARIA, Camellia, SEED, AES-CCM, and TLS 1.3 groups other than X25519MLKEM768, x25519, secp256r1 and secp384r1 (ffdhe groups, secp521r1, x448) |
| `pqc` | no post-quantum (ML-KEM) key exchange, or only the obsolete Kyber draft |
| `server-header` | `Server`, `X-Powered-By` or `X-AspNet*` response header reveals the product name (orange) or version (red) |
| `hsts` | no Strict-Transport-Security header, an invalid one, max-age=0, or max-age under 180 days |
| `cert-trust` | the certificate chain does not verify: self-signed, unknown issuer, intermediate certificates not sent, or an expired intermediate or root |
| `cert-hostname` | no subjectAltName matches the scanned host name |
| `cert-expiry` | the certificate has expired or is not valid yet (red), or expires within 30 days, or a third of its lifespan if shorter (orange) |
| `cert-lifespan` | the certificate is valid for more than 366 days |
| `cert-key` | RSA key under 2048 bits or with a public exponent of 1 (or another invalid one), elliptic curve under 224 bits, or DSA, on the server's certificate, an intermediate or the trust anchor (red); a server key Mozilla leaves out, such as P-521 or Ed25519 (orange) |
| `cert-signature` | MD5 or SHA-1 signature on the server's certificate or an intermediate (red); a server certificate signature outside Mozilla's list, such as sha384WithRSAEncryption (orange) |
| `no-tls` | no TLS handshake at all (rarely product-specific) |

### Writing good entries

- **Cite the page you used.** Use `notes` for anything you inferred or tested yourself rather than read in the docs, and say so, e.g. "Observed behaviour, not documented".
- **One fix per config block.** If a single block resolves several findings, list them all in `findings`. The report shows each fix once and links every finding to it, so readers never paste the same TOML table twice.
- **Start from Mozilla's Intermediate profile** ([Server Side TLS 6.0](https://docs.tlsref.org/server-side-tls.html), [JSON](https://data.tlsref.org/guidelines/6.0.json)). Translate its cipher list (TLS 1.3: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`; TLS 1.2: ECDHE-ECDSA/RSA with AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, in that order) and its group list (X25519MLKEM768, x25519, secp256r1, secp384r1) into the product's syntax. Where the product's docs suggest something weaker, say so in `notes`.
- **Keep TLS 1.3 suites in any cipher list you suggest.** Products that apply one list to both versions otherwise lose TLS 1.3.
- **Be honest when the product cannot do something.** Post-quantum support is the usual case. Say so plainly and give the realistic alternative, such as terminating TLS at a capable proxy.
- **Products on the JDK's own TLS provider** can `extends = ["java-jsse"]` to inherit JVM-wide fixes. Products that bring their own TLS library (BoringSSL, OpenSSL) should not.
- **Non-HTTPS services** can have entries. Those on implicit TLS (LDAPS, SMTPS, IMAPS, implicit FTPS, MQTT or AMQP over TLS, …) can be scanned with their scheme, e.g. `ldaps://host` or `tls://host:port`; the `server-header` check does not run for them. Services that upgrade to TLS with STARTTLS (PostgreSQL, SMTP on 25/587, LDAP StartTLS, explicit FTPS) cannot be scanned yet.

## Production setup

A vendor's production security guidelines become a list of **checks**. The completion report of the `prod-setup` test counts against that list: each check is verified by tlsscan, attested by the user, failed, or still to do (see "Production-setup audit" in the [readme](../../readme.md#production-setup-audit-wso2) for how users run it). Two tables describe it.

### `[[prod_checks]]`: the catalogue

```toml
[[prod_checks]]
id = "keystores"                    # stable: users' attestation files refer to it
section = "runtime"                 # runtime, os or network: the guideline page's sections
title = "Change the default keystores"
source = "https://…/security-guidelines-for-production-deployment/#runtime-level-security"
verified_by = ["prod-default-keystore", "cert-key"]   # finding ids that measure it
component = "management"            # optional: only a scan of this component verifies it
manual = "Remove the default certificate from the truststore."   # what no tool can see
vm = "keytool -list -keystore <copy of the truststore> | grep -i wso2carbon"
k8s = "Copy the truststore out of its Secret, then run the same keytool command on the copy."
applies_if = "an external user store is used"   # optional: when the check applies; if not, the user may attest "not-applicable"
notes = "Anything inferred or tested, labelled as such."
```

- A check needs `id`, `section`, `title`, `source`, and `verified_by`, `manual` or both. A check with only `verified_by` is fully automated: users cannot attest it. `vm` and `k8s` are read-only commands for the user to run, for the manual part; never commands that change the system, and never ones that print secrets (for example, `grep` one field rather than `cat` a file that also holds tokens).
- **Check ids are a contract**: users keep attestation files that name them. Do not rename one; replace it with a new id only when the guideline itself changed.
- **Every `prod-*` finding a product's checks name in `verified_by` needs a fix** (`[[fixes]]`) in that product or a file it extends, so that a failed check always points to how to fix it. `--check-kb` lists the gaps, and the built-in files are tested to have none.
- `vm` and `k8s` appear in the report's to-do list and in the file `--attest-template` prints; `--deployment vm` or `k8s` (or a fleet system's `deployment`) shows only one of them. `manual` is what the user attests: write it so that a yes or no answers it.
- **Inheritance.** Checks shared by several products live in a `kind = "stack"` file (`wso2-carbon.toml`) that the products `extends`. In a product file, an entry whose `id` is inherited **overrides only the keys it sets**, typically `source` (each product's report cites its own vendor page) or `component`. `disabled = true` with only an `id` drops an inherited check that the product's guidelines do not have. Whether a check is complete is validated on the merged result.

### `[prod_setup]`: what the network probes look at

```toml
[prod_setup]
base_port = 9443                    # default HTTPS port: a port offset is worked out from it
guidelines = ["https://…/security-guidelines-for-production-deployment/"]
frame_ancestors_none_breaks = false # true: frame-ancestors 'none' is reported (it breaks the product)
config_rules = "wso2-apim"          # rule set for the review of a copied deployment.toml (wso2-apim, wso2-is)

[[prod_setup.ports]]                # default ports, before any offset
port = 9763
role = "plain-http"                 # tls, plain-http (should not answer) or internal (never beyond the DMZ)
severity = "red"                    # plain-http only: red or orange
name = "HTTP servlet transport"
source = "https://…/default-product-ports/"

[[prod_setup.paths]]                # requested with an unauthenticated GET, no parameters
path = "/carbon/"
roles = ["admin"]                   # admin: should be blocked beyond the DMZ; portal: framing checked
name = "Management console"
source = "https://…"

[prod_setup.default_cert]           # recognises the certificate the product ships with
subject = { CN = "localhost", O = "WSO2", OU = "WSO2" }   # self-signed with all of these
sha256 = ["30:31:1C:…"]             # and/or known fingerprints
source = "https://…"

[prod_setup.credentials_probe]      # the one request of --try-default-credentials
path = "/api/am/admin/v4/settings"  # read-only, answers 200 only to valid credentials
username = "admin"                  # the product's published defaults
password = "admin"
source = "https://…"
```

Profiles merge along `extends`, the product's own values winning: ports by number, paths by path, `guidelines` and default certificates added up. Every entry needs a `source`. Test what you can on a local, throwaway instance and say so in `notes`.

`config_rules` names a rule set of `tlsscan/configreview.py`, the offline review of a copy of the product's `deployment.toml`. The rules are code, not TOML: they compare values with the product's published defaults (its `repository/resources/conf/default.json`) and report key paths, never values. A rule set that adds a finding id needs a check in the product's catalogue that names it in `verified_by` (tested).

### Production-setup finding ids

Fixes and checks can name these ids too. They are measured by the `prod-setup` test (over the network) or by its review of a copied `deployment.toml`.

| id | Raised when |
|---|---|
| `prod-default-keystore` | a port serves the certificate the product ships with, or the configuration still uses the default keystores or their passwords |
| `prod-default-credentials` | the published default admin credentials work, or are still in the configuration |
| `prod-client-credentials` | the bundled web applications still use their default client credentials |
| `prod-plain-http` | a plain-HTTP port answers, or the configuration leaves the HTTP transport on |
| `prod-admin-exposed` | an admin path answers from outside the DMZ |
| `prod-internal-ports` | an internal port (JMX, clustering, broker…) accepts connections from outside the DMZ |
| `prod-frame-ancestors` | a portal sends no `Content-Security-Policy` `frame-ancestors`, or one the product breaks with |
| `prod-default-ports` | the product runs on its default ports |
| `prod-plaintext-secrets` | passwords or secrets stand in the configuration in plain text |
| `prod-datastore` | an embedded H2 database, a database or LDAP connection without TLS, or a root-like account |
| `prod-userstore-read-only` | an external user store is connected read-write |
| `prod-encryption-key` | no symmetric encryption key is configured |
| `prod-tryit` | the Try-It tool is enabled |
| `prod-script-access` | scripts can reach any Java class or method |
| `prod-mediator-access` | mediator access control is not configured |
| `prod-wsdl-secret` | no WSDL URL generation secret, or one shorter than 32 characters |
| `prod-sensitive-query` | credentials are accepted in query strings |
