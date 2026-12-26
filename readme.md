> [!CAUTION]
>
> This tool is under active development and in early stages. 

# TLS Auditing and Reporting

[![Tests](https://github.com/APISec-tools/sec-audit/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/APISec-tools/sec-audit/actions/workflows/tests.yml)
[![Coverage](https://raw.githubusercontent.com/APISec-tools/sec-audit/badges/coverage.svg)](https://github.com/APISec-tools/sec-audit/actions/workflows/tests.yml)
[![Security and code quality](https://github.com/APISec-tools/sec-audit/actions/workflows/code-analysis.yml/badge.svg?branch=main)](https://github.com/APISec-tools/sec-audit/security/code-scanning)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

tlsscan is a simple auditing tool for TLS servers. It reports which protocol versions a server accepts, which cipher suites it accepts for each version, whether it offers post-quantum (ML-KEM) key exchange, whether it supports secure renegotiation and refuses TLS compression, whether its certificate chain is trusted, valid for the host, far enough from expiry and in line with Mozilla's certificate profile, whether its HTTP response headers give away the server software, and whether it sends HSTS. 

Every result is sorted into a traffic-light report: **must change** (red), **could change** (orange) and **OK** (green), each with the evidence and a suggested fix. A skills is also available, allowing your favorite coding agent to help you fix the reported issues.

For WSO2 API Manager and Identity Server, tlsscan also reports how far a deployment is from WSO2's production security guidelines: what it could verify, what failed, what you attested, and what is left to do. Nothing runs on the server: see [Production-setup audit](#production-setup-audit-wso2). Many deployments can be audited in one run from an inventory file: see [Auditing a fleet](#auditing-a-fleet).

> [!IMPORTANT]
>
> **Only use this against a deployment/software you own or control.**

It uses only the Python 3.11+ standard library. It builds raw TLS ClientHello messages itself and reads only the server's first reply, so results do not depend on the local OpenSSL build: SSL 3.0, export ciphers, 3DES and PQC groups can all be tested from any machine. 

The header and certificate checks are the exceptions: they complete normal handshakes with Python's `ssl` module. The header check then sends one `GET /`.

## Motivation

My goal was to provide a simple tool that anyone can use to check the **basics**. In my daily job, I see too many cases of missed configurations, mistakes that you can pay dearly in this new era of AI-driven hacking. 

Don't see this as a replacement of enterprise security tools but rather as the first mandatory step towards better security. If you see red or orange in the report we produce, you have work to do. If you see green, great, move on to the next stage of testing. 

## Setup

```sh
python3.11 -m venv .venv
.venv/bin/pip install -e .
```

After that, `.venv/bin/tlsscan` is on the venv's path. `python -m tlsscan` also works without installing.

## Usage

```sh
tlsscan https://example.com                      # full scan, coloured terminal report
tlsscan https://example.com:8443                 # other port (or -p 8443)
tlsscan https://example.com/login                # a path is accepted and ignored
tlsscan ldaps://ldap.example.com                 # not HTTP: port 636, no header check
tlsscan tls://mq.example.com:5671                # any other protocol over TLS: give the port
tlsscan https://example.com --html report.html   # also write a standalone HTML report
tlsscan https://example.com --json               # machine-readable output
tlsscan https://example.com --brief              # findings only, no detail tables
tlsscan https://example.com --tests pqc          # just the key exchange groups / PQC (fast)
tlsscan https://example.com --tests pqc,versions # combine tests: comma-separated
tlsscan https://example.com --tests http         # just the response headers: Server / X-Powered-By and HSTS
tlsscan https://example.com --tests certs        # just the certificate checks
tlsscan https://intranet.local --cafile corp-ca.pem  # verify the chain against an internal CA
tlsscan https://10.0.0.5 --sni internal.example  # scan an IP but present a host name
tlsscan https://[2001:db8::5]:8443               # IPv6 addresses go in brackets
tlsscan                                          # no arguments: the help, with the tests and examples
```

A misspelled option, test name or scheme is refused with a suggestion, e.g. `--jsno` (did you mean `--json`?), `--tests cert` (did you mean `certs`?), `--tests hsts` (a finding, checked by the `http` test) or `htps://` (did you mean `https://`?).

### Targets

The target is a URL, and its scheme is **required**: it names the protocol the port speaks. The scheme sets the default port, and it decides whether the HTTP header check makes sense: only `https://` and `wss://` carry HTTP tests.

A non-HTTP scheme skips the header check by itself. To skip it on an HTTPS port, leave `http` out of the tests: `--tests versions,ciphers,pqc,certs`.

Other schemes (FTP, LDAP, SMTP) should be testable, but this is not the focus of this tool and it has not been thoroughly tested.

| Scheme | Default port | Header check |
| --- | --- | --- |
| `https://`, `wss://` | 443 | yes |
| `ftps://` | 990 | no |
| `ldaps://` | 636 | no |
| `smtps://` | 465 | no |
| `imaps://`, `pop3s://` | 993, 995 | no |
| `mqtts://`, `amqps://` | 8883, 5671 | no |
| `tls://` | none: give the port | no |

Any other protocol over TLS goes through `tls://` with its port, for example `tls://irc.example.com:6697` for IRC, `tls://sip.example.com:5061` for SIP or `tls://news.example.com:563` for NNTP.

Testing uses *implicit* TLS: the TLS handshake starts as soon as the connection opens, so tlsscan needs no knowledge of the protocol inside. `ftps://` means implicit FTPS on port 990, as in curl. Protocols that start in plaintext and switch to TLS with a protocol command (STARTTLS) are not supported yet. Plain schemes (like http://) are refused.

#### Specifying the tests suite

`--tests` takes any combination of:

- `versions` (protocol versions, plus secure renegotiation and TLS compression)

- `ciphers` (cipher suites per version, plus cipher order and DH size; it includes `versions`), 

- `pqc` (TLS 1.3 key exchange groups, including post-quantum),

- `http` (response headers: the server software they reveal, and HSTS) 

-  `certs` (the server certificate and its chain)

-  `prod-setup` (a product's production security guidelines; needs `--product`: see [Production-setup audit](#production-setup-audit-wso2))

-  `all`, the default: every test above except `prod-setup`, which contacts more of the host than a TLS scan does. Use `--tests all,prod-setup` for both.

   Protocol versions are always probed, because every test needs to know which versions work; their findings only appear when `versions` or `ciphers` is selected.

> [!NOTE]
>
> The renegotiation, compression and HSTS checks, and the checks of intermediate certificates and the trust anchor, are new in this version, inside the existing `versions`, `http` and `certs` tests. A CI job that runs those tests can get a new exit code on a server that did not change: orange for a missing or short HSTS header, red for no secure renegotiation, TLS compression or a weak CA certificate.

### Additional options

| Options         | Description                                                  |
| --------------- | ------------------------------------------------------------ |
| `--cafile FILE` | Verify the certificate chain against this PEM bundle <br />instead of the system CA store, for internal CAs |
| `--timeout`     | seconds per connection, default 5                            |
| `--workers`     | parallel connections, default 4; lower it for fragile servers |
| `--no-ciphers`  | skip cipher-suite enumeration (the slowest part); same as <br />leaving `ciphers` out of `--tests` |
| `--no-color`    | also honours `NO_COLOR`                                      |
| `-q`            | no progress line                                             |
| `-p PORT`       | port, overriding the URL's port and the scheme's default     |

### Product-specific fixes

Tell tlsscan what runs on the port and the report adds the exact steps for that product. Each red or orange finding links to a "How to fix on <product>" section with the file to edit, the config snippet, caveats and the documentation page the fix comes from.

```sh
tlsscan https://apim.example.com:8243 --product wso2-apim          # component picked from the port (gateway)
tlsscan https://apim.example.com:443  --product wso2-apim:gateway  # behind a load balancer: name the component
tlsscan https://is.example.com:9443   --product wso2-is --html is-report.html
tlsscan --list-products                                            # what the knowledge base knows
tlsscan --check-kb --kb ~/company-tls-kb                           # validate your own entries
```

Built-in products: 

- WSO2 API Manager 4.x (`wso2-apim`)

- WSO2 Identity Server 7.x (`wso2-is`)

- WSO2 Integrator / BI on Ballerina (`wso2-integrator-ballerina`)

- Python programs using the `ssl` module (`python`, with components `python:stdlib`, `python:uvicorn` and `python:gunicorn`), 

- `nginx`, 

- `apache-httpd`

   The JVM-wide settings shared by the WSO2 Java-based  products live in `java-jsse`.

The fixes come from a pluggable knowledge base of TOML files, one per product, written from the product's documentation. To add products such as Nexus, or to keep an internal encyclopedia, drop files in `~/.config/tlsscan/kb/`, in a directory listed in `$TLSSCAN_KB`, or pass `--kb DIR`. A file with the same product id overrides the built-in one. See [tlsscan/kb/README.md](tlsscan/kb/README.md) for the format.

### Checking a fix against an earlier scan

Save a JSON report before changing anything, then rescan with `--compare` after the change:

```sh
tlsscan https://app.example.com --product python:uvicorn --json > before.json
# ... change the configuration, restart the server ...
tlsscan https://app.example.com --product python:uvicorn --compare before.json
```

Findings are matched by id and sorted into fixed, improved (red to orange), unchanged, worse (worse severity or a new finding), new checks and not re-checked. A finding the rescan did not evaluate, for example because `--tests` left its test out, is "not re-checked", never "fixed". So is a certificate key or signature finding that was red in a baseline that had read CA certificates, and looks better while the rescan could not check them, and a Mozilla Intermediate finding that looks better while the rescan left out one of the tests (`ciphers`, `pqc`) the baseline built it from. 

The other way round, a red or orange finding from a check the baseline did not run (fewer `--tests`, an older tlsscan without that check, or no result then) is a "new check", never "worse". So is a finding that got worse only through what the baseline could not see: an intermediate certificate or trust anchor it could not check (for example because the server's certificate had expired then), a test it depends on that did not run then, or scope an older tlsscan did not have, such as the secp521r1 and x448 groups. When a finding keeps its colour only through such a part, what the baseline flagged is listed as fixed and the rest as a new check. A baseline taken from a different host or port gives a warning.

### Production-setup audit (WSO2)

WSO2 publishes production security guidelines: for API Manager, [Security Guidelines for Production Deployment](https://apim.docs.wso2.com/en/latest/install-and-setup/setup/deployment-best-practices/security-guidelines-for-production-deployment/); for Identity Server, the [product-level](https://is.docs.wso2.com/en/latest/deploy/security/security-guidelines/product-level-security-guidelines/), [OS-level](https://is.docs.wso2.com/en/latest/deploy/security/security-guidelines/os-level-security-guidelines/) and [network-level](https://is.docs.wso2.com/en/latest/deploy/security/security-guidelines/network-level-security-guidelines/) pages. Each guideline is a **check** in the knowledge base, and the report counts them per section of the guidelines (runtime, OS, network): verified, failed, attested, to do.

Nothing runs on the production system. The evidence comes from three places:

1. **Network probes** (`--tests prod-setup`), from a host in the same network and, optionally, one outside the DMZ (`--outside`). They are read-only: TLS handshakes, unauthenticated `GET`s of fixed paths and TCP connects.
2. **A review of a copy of `deployment.toml`** (`--config FILE`). Copy the file off the server first: `scp` on a VM; on Kubernetes, from its ConfigMap (`kubectl get configmap NAME -o jsonpath=…`) or `helm template`. The report names key paths, never values.
3. **Your answers** for what no tool can see (`--attest FILE`): JVM flags, OS hardening, firewall rules, log rotation and so on. These always show as *attested*, never as *verified*.

```sh
# The network part, plus the configuration copy
tlsscan https://apim.example.com:9443 --product wso2-apim:management --tests all,prod-setup --config ./deployment.toml

# The API gateway is another component: scan it, and pass its report to the main scan
tlsscan https://apim.example.com:8243 --product wso2-apim:gateway --tests all,prod-setup --json > gateway.json
tlsscan https://apim.example.com:9443 --product wso2-apim:management --tests all,prod-setup --config ./deployment.toml --with gateway.json

# From a host outside the DMZ: are the admin consoles and the internal ports blocked?
tlsscan https://apim.example.com --product wso2-apim --tests prod-setup --outside

# The manual checks: print a file to fill in, then pass it in
tlsscan --product wso2-apim --attest-template > answers.toml
tlsscan https://apim.example.com:9443 --product wso2-apim --tests all,prod-setup --config ./deployment.toml --attest answers.toml

# Offline: no target, nothing is sent
tlsscan --product wso2-is --config ./deployment.toml --attest answers.toml
```

**What the probes send.** Ports are the product's defaults plus the port offset.

| Probe | What is sent | When |
| --- | --- | --- |
| Shipped certificate | a TLS handshake on each of the product's TLS ports, to read the certificate | always |
| Plain HTTP | a TCP connect, then `GET /` without TLS, on the product's HTTP ports | always |
| Portal framing | an unauthenticated `GET` of each portal page (no query string, redirects not followed), to read its `Content-Security-Policy` | always |
| Admin paths | an unauthenticated `GET` of the consoles and admin services (`/carbon/`, `/services/`, the Publisher, Admin portal or Console) | only with `--outside` |
| Internal ports | a TCP connect, no data, to JMX, clustering, the message broker and other internal ports | only with `--outside` |
| Default credentials | **one** `GET` of a read-only endpoint (API Manager `/api/am/admin/v4/settings`, Identity Server `/scim2/Me`) with the published `admin` password, never retried. A failed attempt may still count towards locking the account | only with `--try-default-credentials` |

The paths go to the servlet port (9443 plus the offset) when the scanned port is another product port, such as the API gateway's. Admin paths and internal ports matter only from outside the DMZ, so without `--outside` those two findings are reported as unknown, not green.

**The port offset** comes from `--port-offset`, else `[server] offset` in the `--config` copy, else the distance of the scanned port from the product's default port (9447 means offset 4). The report says which. When the scanned port is not a product port (443 on a load balancer, say), the offset is unknown: 0 is assumed for the probes, and the default-ports check is not judged.

**The configuration review** compares the copy with the defaults the product ships (its `repository/resources/conf/default.json`). It flags shipped passwords and keystores, the default admin and client credentials, plain-text secrets (a value that is not a `$secret{…}`, `$env{…}` or `$sys{…}` reference), embedded H2 databases, database and LDAP connections without TLS or with a privileged account, the HTTP transport left on, the encryption key, and the product-specific settings in the table under [What is checked](#production-setup-wso2). It reads a copy of at most 4 MiB, and prints key paths, never values, even in error messages.

**Attestations** are a TOML file you keep with your deployment's records. Start from `--attest-template`, which lists every check that has a manual part, with what to check and a read-only command for a VM and for Kubernetes:

```toml
product = "wso2-apim"

[checks."client-renegotiation"]
status = "done"                 # done, not-applicable or not-done
by = "ops team"                 # required for done and not-applicable
date = 2026-12-20               # a TOML date, required for done and not-applicable
note = "JAVA_OPTS in the helm values, PR #123"
```

An unknown check id stops the run, with a suggestion. `not-applicable` is accepted only for checks the report marks "applies only if …". A check that tlsscan measures entirely cannot be attested: the line is ignored, with a note. **A measurement beats an attestation:** a check attested done whose finding is red or orange is *failed*, and the report shows the conflict.

**The completion report** follows the findings, in the text, HTML and JSON reports. Each check is:

- **failed**: a finding behind it is red or orange (with the fix number from the knowledge base);
- **to do**: not measured yet, with the command that would measure it (rerun with `--config`, from outside with `--outside`, or scan the gateway and pass it with `--with`), or its manual part is not attested;
- **attested**, **verified + attested** or **verified**: done;
- **not applicable**: attested so, or shown by the configuration (for example the read-only check of an LDAP user store, when the user store is not LDAP). Not counted in the total.

`--deployment vm` or `--deployment k8s` keeps only the matching commands in the to-do list. `--compare` with an earlier `--json` report also lists the checks whose status changed. The exit code still comes from the measured findings only: a to-do or attested check never changes it, and an offline run that measured nothing exits 3.

### Auditing a fleet

Most teams run many deployments and audit them regularly. An inventory file describes them all, and one command audits every one, with a summary of the whole fleet and a comparison with the previous run.

```toml
[defaults]
tests = ["all", "prod-setup"]
report_dir = "reports/{date}"       # one directory per run, named by its UTC start time
formats = ["json", "html"]
compare = "previous"                # compare each report with the same report of the latest earlier run
max_config_age_days = 30            # warn when a deployment.toml copy is older

[[systems]]
name = "apim-prod-eu"
product = "wso2-apim"
deployment = "k8s"                  # vm or k8s: the commands the to-do list shows
tags = ["prod", "eu"]
config = "copies/apim-prod-eu/deployment.toml"
attest = "attest/apim-prod-eu.toml"
targets = [
  { url = "https://apim-eu.example.com:9443", component = "management" },
  { url = "https://apim-eu.example.com:8243", component = "gateway" },
]

[[systems]]
name = "public-site"
tests = ["all"]
targets = ["https://www.example.com"]
```

```sh
tlsscan --inventory-template > fleet.toml       # a commented file to start from
tlsscan --inventory fleet.toml --dry-run        # check it, and list what a run would contact
tlsscan --inventory fleet.toml                  # run it: a table on stdout, reports in reports/<run>/
tlsscan --inventory fleet.toml --tag prod       # only the systems tagged prod (all tags given must match)
tlsscan --inventory fleet.toml --select apim-prod-eu --parallel 2 --json
```

- **Checked before anything is sent.** Unknown keys (with a suggestion), unknown products, components or tests, unreadable files, bad URLs, duplicate names and reports that would overwrite each other are all listed at once, and the run exits 3. Paths are relative to the inventory file.
- **No secrets, no fetching.** Keys that look like they hold a secret (`password`, `token`…) are refused. tlsscan fetches no file itself (no `kubectl`, `ssh` or `scp`): your own job refreshes the `deployment.toml` copies, and the report warns when one is older than `max_config_age_days`.
- **`--dry-run`** lists every file a run would read, every port and path it would contact (including the default-credentials request, if `try_default_credentials = true`), and every report it would write, without sending anything, not even a DNS query. Use it to get a run approved.
- **One system, one completion report.** Each target gets its own JSON and HTML report; the system's completion report, built from all its targets, appears in each. The production-setup probes run once per host, with its first target, and the configuration review is reported with the first target that answers.
- **Run directories are never reused**, and reports are written atomically. Each run directory also holds `summary.json` and an `index.html` linking to every report. A system that cannot be reached is reported as an error; the others still run.
- **Exit code:** the worst verdict of the fleet (0, 1 or 2), or 3 if any system could not be concluded, so a partial fleet never passes a CI job.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | everything green |
| 1 | at least one orange finding, no red |
| 2 | at least one red finding |
| 3 | no verdict: the scan failed (DNS, connection, or no TLS on the port), no selected test reached a result (e.g. `--tests http` on a server that answered 503), the command line was invalid (including a target without a scheme, `http://`, a STARTTLS scheme, or `--tests http` on a scheme that does not carry HTTP, and no arguments at all, which prints the help), or tlsscan hit an internal error. Codes 0 to 2 are only ever verdicts |

This makes it usable as a CI or monitoring gate, e.g. `tlsscan https://host --brief -q || alert`. Checks of a production-setup report that are still to do, or only attested, never change the code. A fleet run exits with the worst verdict of its systems, or 3 if any of them could not be concluded.

## What is checked

| Check | Red: must change | Orange: could change | Green: OK |
|---|---|---|---|
| SSL 3.0 / TLS 1.0 / TLS 1.1 | any enabled | | none enabled |
| TLS 1.2 | neither TLS 1.2 nor 1.3 | | enabled (or TLS 1.3 only) |
| TLS 1.3 | | not supported | supported |
| Secure renegotiation (RFC 5746) | the TLS 1.2 (or older) ServerHello has no renegotiation_info (CVE-2009-3555) | | signalled, or TLS 1.3 only |
| TLS compression | the server compresses records when offered DEFLATE or LZS (CRIME, CVE-2012-4929) | | none, or TLS 1.3 only |
| NULL, anonymous, EXPORT, RC4, DES suites | any accepted | | none |
| 3DES (Sweet32) | any accepted | | none |
| Forward secrecy | | static RSA/DH key exchange accepted | all suites ECDHE/DHE |
| CBC suites in TLS 1.2 | | any accepted | AEAD only |
| Cipher choice | | a client listing weak suites first gets a weak one | server picks a strong suite |
| DHE parameters | prime under 2048 bits | | 2048 bits or more |
| Mozilla Intermediate (v6.0) | | strong suites or groups Mozilla leaves out: DHE (TLS 1.2 suites and TLS 1.3 ffdhe groups), the secp521r1 and x448 curves, ARIA, Camellia, SEED, AES-CCM, pre-standard ChaCha20 | cipher suites match Mozilla Intermediate, or Modern for TLS 1.3 only |
| Post-quantum key exchange | | not offered, or only the obsolete Kyber draft | X25519MLKEM768 or another ML-KEM group |
| Certificate chain | self-signed, unknown issuer, intermediate certificates not sent, or an expired intermediate or root | | verifies against the system CA store, or `--cafile` |
| Certificate host name | no subjectAltName matches the scanned name (also when only the Common Name does) | | a subjectAltName matches |
| Certificate expiry | expired, or not valid yet | expires within 30 days, or within a third of its lifespan if that is shorter (a 6-day certificate turns orange 2 days before expiry): "expires in N days" | valid, with the days left |
| Certificate lifespan | | more than 366 days (Mozilla Intermediate maximum) | 366 days or less (Mozilla recommends 90) |
| Certificate key | RSA under 2048 bits or with public exponent 1 (or another invalid exponent), elliptic curves under 224 bits (e.g. P-192), DSA; on the server's certificate, an intermediate or the trust anchor (the root, or the CA certificate given to `--cafile`) | another curve (e.g. P-224, P-521), Ed25519/Ed448, on the server's certificate | ECDSA P-256 or P-384, RSA 2048 bits or more |
| Certificate signature | MD5 or SHA-1 (including the older OIW identifiers and RSA-PSS with SHA-1), on the server's certificate or an intermediate | strong but not in Mozilla's list (e.g. sha384WithRSAEncryption, RSA-PSS with SHA-256), or not recognised, on the server's certificate | sha256WithRSAEncryption, ecdsa-with-SHA256/384/512 |
| Server software in response headers | `Server`, `X-Powered-By`, `X-AspNet-Version` or `X-AspNetMvc-Version` contains a version number | a recognised product name (e.g. `WSO2 Carbon Server`, `ballerina`, `nginx`), or any `X-Powered-By` / `X-AspNet*` header | no such header, or a generic `Server` value. On a 502, 503 or 504 response this is reported as **unknown** instead |
| HSTS (`Strict-Transport-Security`) | | missing, invalid (browsers ignore it), `max-age=0`, or `max-age` under 180 days | `max-age` of 180 days or more (Mozilla asks for 2 years: below that, the finding says so). Not checked for an IP address, which browsers never note as an HSTS host. On a 502, 503 or 504 response without the header: **unknown** |

The baseline is [Mozilla Server Side TLS 6.0](https://docs.tlsref.org/server-side-tls.html), Intermediate profile ([JSON](https://data.tlsref.org/guidelines/6.0.json)): 

- TLS 1.2 and 1.3; for TLS 1.2 only ECDHE suites with AES-GCM or ChaCha20-Poly1305; key exchange groups X25519MLKEM768, x25519, secp256r1 and secp384r1; the client chooses the cipher. Its constants are in `tlsscan/constants.py` (`MOZILLA_*`). 
- Two orange checks are stricter than Mozilla's wording, which simply leaves these suites out of its lists: CBC and suites without [forward secrecy](https://en.wikipedia.org/wiki/Forward_secrecy#). 
- The certificate checks follow the profile's `certificate_types`, `certificate_curves`, `rsa_key_size`, `certificate_signatures` and `maximum_certificate_lifespan` for the server's certificate; the 30-day expiry countdown is `CERT_EXPIRY_WARN_DAYS`, next to them in `tlsscan/constants.py`, shortened to a third of the lifespan for short-lived certificates. Intermediate certificates are held only to the red conditions (broken hash, weak key): CAs commonly use sha384WithRSAEncryption, which is fine. The trust anchor is held to the weak-key condition only: clients rely on its key, not on its signature.
- The HSTS minimum, `HSTS_MIN_AGE` (180 days), is tlsscan's own floor. Mozilla's `hsts_min_age` is 2 years (`MOZILLA_HSTS_MIN_AGE`): between the two, the finding stays green and mentions it.

The rules live in `tlsscan/findings.py`, one small function each, so thresholds and wording are easy to change.

### Production setup (WSO2)

With `--tests prod-setup` (network) and `--config` (a copy of `deployment.toml`), for products with a production checklist (`wso2-apim`, `wso2-is`). When both see a problem, they report it under the same finding, with the evidence of each.

| Check | Red: must change | Orange: could change | Green: OK |
|---|---|---|---|
| Shipped keystore (`prod-default-keystore`) | a product TLS port serves the certificate WSO2 ships (by fingerprint, or self-signed with its subject); the configuration keeps a shipped keystore password | the configuration keeps a shipped keystore file name, or the truststore's shipped password; for Identity Server, no separate internal or TLS keystore | none of these |
| Default admin credentials (`prod-default-credentials`) | the one request with the published `admin` password is accepted; API Manager's configuration keeps that password | Identity Server's configuration keeps it (it sets the password only when the account is created) | the request is refused (401, 403), and the configuration has another password |
| Default client credentials (`prod-client-credentials`) | the configuration keeps the bundled web applications' shipped password or its hash | | both changed |
| Plain HTTP (`prod-plain-http`) | a plain-HTTP port of the product accepts connections, even to redirect to HTTPS; the configuration leaves an HTTP transport on | | closed, and disabled |
| Admin paths (`prod-admin-exposed`) | from outside the DMZ, a console or admin path answers (anything but 403, 404 or no answer) | | blocked. Without `--outside`: **unknown** |
| Internal ports (`prod-internal-ports`) | from outside the DMZ, an internal port accepts a TCP connection | | all closed or filtered. Without `--outside`: **unknown** |
| Portal framing (`prod-frame-ancestors`) | | a portal page has no `Content-Security-Policy` `frame-ancestors` (`X-Frame-Options` alone does not count); for Identity Server, `frame-ancestors 'none'`, which breaks the product | a `frame-ancestors` source list |
| Default ports (`prod-default-ports`) | | port offset 0 | an offset. **Unknown** when the offset cannot be known |
| Plain-text secrets (`prod-plaintext-secrets`) | | a password, secret, key or token value in clear instead of a `$secret{…}`, `$env{…}` or `$sys{…}` reference | all references |
| Data stores (`prod-datastore`) | a production database on embedded H2 (API Manager `apim_db`, `shared_db`; Identity Server `identity_db`, `shared_db`) | a JDBC URL without TLS or with TLS off, a privileged account (`root`, `sa`, `postgres`…), `ldap://` | external, over TLS, with an application account |
| Read-only user store (`prod-userstore-read-only`) | | an external LDAP or Active Directory user store connected read-write | read-only; not applicable when the user store is not LDAP |
| Encryption key (`prod-encryption-key`) | Identity Server: no `[encryption] key` (it then uses the key it ships with) or the shipped key | API Manager: no key (from 4.7.0 each node generates its own, which breaks clusters) | a key of your own |
| Try-It tool (`prod-tryit`) | | API Manager: not disabled | disabled |
| Script access (`prod-script-access`) | | API Manager: scripts may use any Java class, or a block list instead of an allow list | an allow list |
| Mediator access (`prod-mediator-access`) | | API Manager: no mediator allow list | an allow list |
| WSDL URL secret (`prod-wsdl-secret`) | | API Manager: shorter than 32 characters | 32 characters or more, or a reference. Not set: a note (needed only for SOAP WSDL URLs) |
| Sensitive query parameters (`prod-sensitive-query`) | | Identity Server: credentials accepted in query strings, or a restricted list that misses some | rejected |

Checks with no measurable part (OS hardening, log rotation, JVM flags, failover…) appear only in the completion report, as to do until attested.

## How it works

- **Protocols**: one ClientHello per version, offering every known suite; a version counts as supported only if the server answers with that exact version.

- **Cipher suites**: offer all remaining suites, note the one the server picks, remove it and repeat until the server refuses. If a big hello is refused, the list is retried in chunks of 64, so a server that refuses large hellos is not mistaken for one that accepts none. Hellos between 256 and 511 bytes are padded to 512 with the padding extension, because at least one TLS implementation hangs on a ClientHello of that size ([RFC 7685, section 4](https://www.rfc-editor.org/rfc/rfc7685#section-4); OpenSSL added the same workaround in 1.0.1g for what its [changelog](https://raw.githubusercontent.com/openssl/openssl/OpenSSL_1_0_1-stable/CHANGES) calls the "TLS hang bug").

- **Cipher choice**: the accepted suites are offered once as found and once weakest-first. This shows whether the server imposes its own order, and whether a client can be steered to a weak suite.

- **Key exchange groups and PQC**: TLS 1.3 hellos offering a single group and no key share. A server that supports the group answers with a HelloRetryRequest naming it, so no ML-KEM key is ever generated. Tested: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, pure MLKEM512/768/1024, the obsolete X25519Kyber768Draft00, x25519, x448, secp256r1/384r1/521r1 and ffdhe2048/3072/4096.

- **DH size**: when DHE suites are accepted, the handshake is read up to the ServerKeyExchange to measure the prime.

- **Renegotiation and compression**: one more hello at the highest TLS 1.2 (or older) version, offering DEFLATE, LZS and null compression. Every legacy hello carries the renegotiation signal (TLS_EMPTY_RENEGOTIATION_INFO_SCSV), so the ServerHello shows whether the server supports RFC 5746 (it then answers with a renegotiation_info extension) and whether it compresses. If the server does not accept a hello with compression methods, tlsscan asks again with null only: the renegotiation answer still counts, and compression is reported as unknown. tlsscan never renegotiates, so it cannot tell whether a server that lacks RFC 5746 allows renegotiation at all. TLS 1.3 has neither feature, so a TLS 1.3-only server is green for both.

- **Certificate**: two handshakes with Python's `ssl` module, using the same protocol and cipher settings as the header check, so a legacy-only server can be checked too. The first verifies nothing: it fetches the server certificate, which tlsscan parses itself (a small DER reader in `tlsscan/x509.py`, no third-party code). The second verifies the chain against the system CA store, or `--cafile`, with host-name checking off, and reads the chain OpenSSL verified (Python 3.13+ has a public method for it; on 3.11 and 3.12 tlsscan uses the private one, and reports the intermediates as not checked if neither works). The certificates between the server's and the trust anchor are checked for broken signatures and weak keys, and the trust anchor for a weak key only, as nothing relies on its signature. tlsscan matches the host name itself (subjectAltName only, wildcards covering exactly one label, RFC 9525). OpenSSL checks validity dates after it has built and trusted the chain, and uses the same error for an expired server certificate and an expired CA certificate. So a date error while the server's own certificate is within its dates means an intermediate or root has expired (red), and an expired server certificate on a trusted chain counts as trusted, its expiry being reported once, by the expiry check. A server that requires a client certificate aborts both handshakes: up to TLS 1.2 its certificate is sent unencrypted before that point, so tlsscan reads it from the raw handshake messages, runs the other checks on it, and reports trust as **unknown**. A `--cafile` that holds no certificate stops the scan with exit code 3. If Python has no CA certificates at all (a python.org macOS build before "Install Certificates.command", or a minimal container), trust is reported as **unknown** rather than red, except for a self-signed server certificate, which no CA store would trust. Names from the certificate are cleaned like the response headers below, except that subjectAltName DNS names are cut at 255 characters rather than 200, so that no valid name is shortened before it is matched. Expiry is counted from the start of the scan.

- **Response headers**: for `https://` and `wss://` targets only, one HTTPS `GET /` (certificate not verified, redirects not followed). Only the response head is read, and only the four headers above and the first `Strict-Transport-Security` header (the only one browsers use, RFC 6797) are kept, so cookies and page content never reach the report. A response head that never ends (a timeout, reset or close before the blank line after the headers, or more than 64 KB of headers) proves nothing about the headers it lost: the complete header lines that arrived are still judged (a disclosed version stays red), and a check whose header is missing is reported as unknown. Interim responses (1xx, such as `103 Early Hints`) are skipped; lines may end with CRLF or a bare LF (RFC 9112, section 2.2). The HSTS value is parsed as RFC 6797 section 6.1 defines it: directives separated by `;`, `max-age` required and made of digits, each directive at most once, unknown directives ignored. Header values and the status line come from the server, so before any report sees them, non-printable characters become visible `\xNN` escapes and each value is cut to 200 characters (at most 16 such headers are kept). 

  This stops a hostile server or proxy from sending terminal escape sequences that retitle the terminal or overwrite report lines. Removing the `Server` header and setting it to a generic value are both green. A 502, 503 or 504 response is a gateway error (RFC 9110): a proxy answered because the application did not, so a missing or generic header proves nothing and the result is reported as unknown, in a separate section that does not change the verdict. A product name or version on such a response is still reported. If the HTTPS request fails, or the port does not answer HTTP, the result is also unknown. CDN values such as `cloudflare` are not product names in this sense and stay green. The list of recognised products is `_PRODUCT_RE` in `tlsscan/findings.py`.

  > [!TIP]
  >
  > If you choose to keep the Server header, set it to a true value (say Apache) when the server is Nginx for example. Just to confuse automated scanners a bit :-) Be smart about this and use credible values depending on the hosting platform (no IIS server on Linux!)

- **Production setup**: the probes in `tlsscan/prodsetup.py` reuse the HTTP code of the header check (no redirects followed, only the response head read, server text cleaned the same way) and plain TCP connects; a TCP connect cannot tell which program listens on a port, and the findings say so. The configuration review (`tlsscan/configreview.py`) is code, not TOML: one rule per finding, comparing the copy with the product's published defaults, following `$ref{…}` references, and recording key paths only. The completion report (`tlsscan/completion.py`) merges this scan, the `--with` reports and the attestations, and a fleet run (`tlsscan/inventory.py`, `tlsscan/bulk.py`) does the same for every system of an inventory, through the same code as a single run (`tlsscan/runner.py`).

## Limitations

- Only one certificate is checked: the one the server picks for Python's ClientHello. A server with both an RSA and an ECDSA certificate shows one of them. Intermediate certificates are checked for broken signatures and weak keys only when the chain verifies, and their dates only through OpenSSL's chain verification. OpenSSL hands over the chain only after a successful verification, so an untrusted chain or an expired server certificate leaves the intermediates and the trust anchor unchecked: the certificate details and the key and signature findings then say so.
- No revocation (OCSP, CRL), OCSP stapling or Certificate Transparency checks yet, though Mozilla's profile covers stapling. HSTS preload status is not checked.
- Chain trust depends on Python's CA store, which may differ from the stores of browsers and other clients.
- The server's preferred order of key exchange groups is not measured; each group is probed on its own.
- The header check sees only the response to `GET /` on the scanned port. Behind a load balancer or CDN, that is the front end's header; error pages, other paths and the backend are not checked.
- No SSLv2, STARTTLS (explicit FTPS, SMTP, IMAP, LDAP and so on: see [Targets](#targets)), or vulnerability probes such as Heartbleed or ROBOT. You can use [testssh](https://testssl.sh) for that.
- PSK, SRP and Kerberos suites (which need client credentials or tickets) and GOST suites (which need GOST server keys) are not tested.
- Results reflect one IP address from one vantage point. Behind a load balancer, other backends may be configured differently.
- The production-setup audit covers WSO2 API Manager 4.x and Identity Server 7.x, and only the security guideline pages (not the general deployment checklist). It sees what the network and one copy of `deployment.toml` show: other configuration files (`log4j2.properties`, `catalina-server.xml`, secondary user stores), JVM flags and the operating system are manual checks. From outside the DMZ, it can only test the paths and ports the knowledge base lists.
- Only scan servers you own or are authorised to test.

## Agent skill: let an AI assistant fix the configuration

[skills/tls-hardening/](skills/tls-hardening/) is a skill in the open [Agent Skills format](https://agentskills.io/specification): a folder containing `SKILL.md` (YAML frontmatter plus instructions) and a `references/` folder. Any assistant that supports the format can use it. It tells the assistant how to run tlsscan for a baseline, find the product in the code, apply only the knowledge-base fixes (citing each fix's source), and verify them with `--compare`. For a WSO2 production-setup audit, it also walks you through the to-do list and helps you fill the attestation file, without ever asking for a secret value.

The division of work is fixed in the skill. The assistant may run tlsscan and edit files. **You** start, stop and restart the server: the assistant asks you to restart it before each rescan and never does so itself. It also does not install packages or scan hosts you did not name.

The assistant asks before every file change. It shows the exact diff, and edits only the files you approve; approval of an earlier round does not carry over. Before changing a file, it copies it to `.tlsscan-backup/<date-time>/` at the project root, checks the copy, and lists every file in a `MANIFEST.txt` there. If the copy fails, the file is not edited. The backup folder holds a `.gitignore` with `*`, so git ignores it. When a round touches a sensitive file (a `.env`, a private key, or a configuration with passwords such as WSO2 `deployment.toml`), the plan also adds `.tlsscan-backup/` to the project's `.gitignore` and to the `.dockerignore` of each Docker build context, and the copy is made only after those entries are in place. Secret values are masked in plans and diffs. TLS settings, including environment variables such as `OPENSSL_CONF`, go only in files under version control (code, Dockerfile, compose file, launcher script), never in a gitignored `.env`, so every checkout and deployment gets them. Restoring from a backup also needs your approval, and the assistant never deletes backups. It does not use `sudo`: for files that need it, such as `/etc/nginx/nginx.conf`, it gives you the commands to run.

Where to put the folder depends on the client (each one documents its own skills directory). Copy or link the whole `tls-hardening` folder there, and make sure `tlsscan` is on the `PATH` the assistant uses, or that it can run `python3 -m tlsscan` from this repository.

## Development

This tool was entirely developed using Claude Code.

- Architecture was carefully crafted to be extensible (KB and new tests). It should be easy for anyone to extend this tool. 
- KB only contains verified, referenced information (i.e. not assumed from the models memory)
- Every addition to the code has gone through several code reviews and security reviews, using different sessions and models
- Skills are built in such as way that all actions must be approved. If you want the agent to be autonomous, you can edit the skill, but be careful depending on the system you're editing. Better approve than blindy trust configuration changes in a critical system. In any case, agent is instructed to always take a backup (do verify!)

#### Running Unit Tests

```sh
.venv/bin/python -m unittest discover tests
```

Unit tests cover ClientHello encoding, ServerHello / HelloRetryRequest / alert parsing, cipher classification, certificate parsing (certificates built in the test, plus truncated and corrupted ones) and host-name matching, every findings rule, the three renderers, and the knowledge base. One certificate test starts a local TLS server with a throwaway self-signed certificate; it needs the `openssl` command and is skipped without it. Knowledge-base tests check that every built-in file validates, that each WSO2 product has a fix for every actionable finding, and cover override order, `extends`, component selection, error messages and HTML escaping. Skill tests check the frontmatter and size limits of the Agent Skills specification, and that the skill's references match the tool (every finding id, and the product and component ids). Compare tests cover baseline loading and the classification of changes. Production-setup tests cover the probes against local servers (including the one credentials request, sent only with the flag), the configuration review (asserting that no secret value from the file reaches any report), the attestation rules and check statuses, the CLI options, and fleet runs (validation before any socket is opened, a dry run that opens none, isolated failures, run directories never reused, comparison with the previous run). They need no network: the local servers listen on 127.0.0.1.

## License

Apache License 2.0. See [LICENSE](LICENSE).
