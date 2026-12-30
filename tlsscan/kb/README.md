# tlsscan knowledge base

This folder holds the product "encyclopedia": per-product instructions that `tlsscan --product <id>` adds to a report. Each red or orange finding links to the steps that fix it on that product, with a config snippet and the documentation page the steps come from.

Built in: `wso2-apim`, `wso2-is`, `wso2-integrator-ballerina`, `nginx`, `apache-httpd`, `python`, and the shared stack `java-jsse`.

These files hold TLS fixes only. prodscan, the production-setup audit built on tlsscan, keeps its checklists and the fixes for its `prod-*` findings in its own knowledge base ([prodscan/kb/README.md](../../prodscan/kb/README.md)); each of its product files names a product of this one, and its fixes are added to that product at load time, so reports number both together. A `[prod_setup]` or `[[prod_checks]]` table here is an error.

## Adding a product

1. Read the product's documentation on TLS: protocols, cipher suites, key exchange groups / post-quantum, DH parameters, and where the server certificate, its intermediates and its private key are configured.
2. Create `<product-id>.toml` (format below). Write one fix per config change, and list in `findings` every finding that change resolves.
3. Run `tlsscan --kb <your-dir> --check-kb`. It reports format errors and which findings have no fix yet. `tlsscan --kb <your-dir> --kb-html kb.html` shows the result as a page: an index, every product with its own and inherited fixes, and which products fix each finding id, with a search box and filters.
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
docs = ["https://help.sonatype.com/..."]   # http(s) links only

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

When a fix holds for several releases that each document it on their own page, such as the default `java.security` of each JDK, `source` can be a list of URLs. Put the main one first: the reports show every link, and the JSON report gives the first as `source` and all of them as `sources`.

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
