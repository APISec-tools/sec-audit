> [!CAUTION]
>
> This tool is under active development and in early stages. 

# prodscan: production-readiness audit of WSO2 deployments

prodscan reports how far a WSO2 API Manager or Identity Server deployment is from the vendor's production security guidelines: what it could verify, what failed, what you attested, and what is left to do. Nothing runs on the server. It can audit a whole fleet of deployments in one run from an inventory file, and compare each run with the previous one.

It is built on [tlsscan](../readme.md), from the same repository and package: everything TLS and HTTP (protocol versions, cipher suites, certificates, the `Server` header, HSTS) is tlsscan's scan, and prodscan adds the product's own checks and the completion report. Like tlsscan, it uses only the Python 3.11+ standard library.

> [!IMPORTANT]
>
> **Only use this against a deployment you own or are authorised to test.** prodscan goes deeper than a TLS scan: the product's other ports, its portal pages and, from outside the DMZ, its admin paths and internal ports. See [What the probes send](#what-the-probes-send) and use `--dry-run` with an inventory to get a run approved first.

The tool does not try to break anything. It only audits. However, we recommend you test it first against non-productive environments to acquire experience before applying changes to production. **Always follow the official documentation guidelines and/or instructions given by the support team.**

## The guidelines

For API Manager, [Security Guidelines for Production Deployment](https://apim.docs.wso2.com/en/latest/install-and-setup/setup/deployment-best-practices/security-guidelines-for-production-deployment/); for Identity Server, the [product-level](https://is.docs.wso2.com/en/latest/deploy/security/security-guidelines/product-level-security-guidelines/), [OS-level](https://is.docs.wso2.com/en/latest/deploy/security/security-guidelines/os-level-security-guidelines/) and [network-level](https://is.docs.wso2.com/en/latest/deploy/security/security-guidelines/network-level-security-guidelines/) pages. Each guideline is a **check** in prodscan's knowledge base, and the report counts them per section of the guidelines (runtime, OS, network): verified, failed, attested, to do. The general deployment checklist (performance, high availability, backups) is out of scope, except where the security pages repeat an item.

The evidence comes from three places:

1. **Network probes**, from a host in the same network and, optionally, one outside the DMZ (`--outside`). They are read-only: TLS handshakes, unauthenticated `GET`s of fixed paths and TCP connects. tlsscan's TLS tests run with them.

2. **A review of a copy of `deployment.toml`** (`--config FILE`). Copy the file off the server first: `scp` on a VM; on Kubernetes, from its ConfigMap (`kubectl get configmap NAME -o jsonpath=…`) or `helm template`. The report names key paths, never values. 

   > [!WARNING]
   >
   > **If the deployment file contains sensitive data, redact it.** (manually! or via a script, not with an AI tool!)

3. **Your answers** for what no tool can see (`--attest FILE`): JVM flags, OS hardening, firewall rules, log rotation and so on. These always show as *attested*, never as *verified*.

## Setup

prodscan is installed with tlsscan (see the [readme](../readme.md#setup)): after `.venv/bin/pip install -e .`, `.venv/bin/prodscan` is on the venv's path. `python -m prodscan` also works without installing.

## Usage

```sh
# The network part, plus the configuration copy
prodscan https://apim.example.com:9443 --product wso2-apim:management --config ./deployment.toml

# The API gateway is another component: scan it, and pass its report to the main scan
prodscan https://apim.example.com:8243 --product wso2-apim:gateway --json gateway.json
prodscan https://apim.example.com:9443 --product wso2-apim:management --config ./deployment.toml --with gateway.json

# From a host outside the DMZ: are the admin consoles and the internal ports blocked?
prodscan https://apim.example.com --product wso2-apim --outside

# The manual checks: print a file to fill in, then pass it in
prodscan --product wso2-apim --attest-template > answers.toml
prodscan https://apim.example.com:9443 --product wso2-apim --config ./deployment.toml --attest answers.toml

# Offline: no target, nothing is sent
prodscan --product wso2-is --config ./deployment.toml --attest answers.toml

# The answers changed: recompute the last report with them, without testing again
prodscan --from prodscan-apim.example.com-9443-20261230T101502Z.json --attest answers.toml

# Which products have a checklist; every check, probe and fix as a searchable page
prodscan --list-products
prodscan --kb-html checklists.html
```

`--product` is required: `wso2-apim` (API Manager 4.x, components `management` and `gateway`) or `wso2-is` (Identity Server 7.x). The target must be the product's `https://` URL. With a target, the probes and tlsscan's certificate checks always run; `--tests` picks which of tlsscan's other TLS tests run too (`versions`, `ciphers`, `pqc`, `http`, `certs`, default `all`), whose findings the completion report also uses (cipher suites, HSTS, the `Server` header). `--no-color`, `--compare`, `--sni`, `--cafile`, `--timeout` and `--workers` work as in tlsscan. One difference: the internal ports are all probed at once unless `--workers` is given (or `workers` in an inventory), because a port behind a firewall that drops connections answers only when `--timeout` runs out, and probing them in rounds would add a timeout per round. The admin paths are requested meanwhile, and the progress line says how many ports are still silent. "No answer (filtered)" is the result you want from outside; `--timeout` shortens the wait, at the risk of reporting a slow open port as filtered.

Run `prodscan --help` for every option.

### Output

The reports always go to files. Without `--html` or `--json`, a run writes both, an HTML report to read and a JSON report for `--compare`, `--with` and scripts, in the current directory, named after the target and the start time: `prodscan-HOST-PORT-20261230T101502Z.html` and `.json` (`prodscan-offline-PRODUCT-….html` for an offline review). Name one option to write only that report: `--json gateway.json`, or `--json` alone for its default name. A default name is never reused: if the file exists, the run stops before anything is sent (exit 3). A name you give is overwritten.

While it runs, prodscan prints what it read (the configuration copy and its date, the attestation file and how many checks it answers) and each step as it finishes, with its time: the TLS tests, the port and path probes, the configuration review. In a terminal, the step under way is shown on one line, updated in place ("cipher suites: 6 accepted so far"); in a log, a step that takes longer than 15 seconds prints a "still …" line. Then it prints a summary: the verdict, the red and orange findings, the accepted ones, the completion table and the failed checks, and the paths of the reports. `-q` leaves out the progress and prints only the summary and the paths.

Every report lists the settings of the run and where each came from, the command line or the default, or in a fleet run the inventory: the system's table, its target, or `[defaults]`. The HTML report's header and the console summary name the tests and every setting not left at its default on one line, the HTML report has a "Run options" table, and the JSON report an `options` list. The port offset is the one given, or the one the probes worked out, with where from. This is where to look when a check stays to do with "not measured": a system's `tests = ["certs"]` replaces the `tests` of `[defaults]`, and its report says `tests certs (inventory: the system's table)`.

`-` as a file name writes that report to stdout, for a pipe: `prodscan URL --product wso2-is --json - | jq .verdict`. The progress and the summary then go to stderr, so that stdout holds the report alone. Only one report can go to stdout.

### What the probes send

Ports are the product's defaults plus the port offset.

| Probe | What is sent | When |
| --- | --- | --- |
| Shipped certificate | a TLS handshake on each of the product's TLS ports, to read the certificate | always |
| Plain HTTP | a TCP connect, then `GET /` without TLS, on the product's HTTP ports | always |
| Portal framing | an unauthenticated `GET` of each portal page (no query string, redirects not followed), to read its `Content-Security-Policy` | always |
| Admin paths | an unauthenticated `GET` of the consoles and admin services (`/carbon/`, `/services/`, the Publisher, Admin portal or Console) | only with `--outside` |
| Internal ports | a TCP connect, no data, to JMX, clustering, the message broker and other internal ports | only with `--outside` |
| Default credentials | **one** `GET` of a read-only endpoint (API Manager `/api/am/admin/v4/settings`, Identity Server `/scim2/Me`) with the published `admin` password, never retried. A failed attempt may still count towards locking the account | only with `--try-default-credentials` |

tlsscan's tests add their own handshakes to the scanned port, and one `GET /` for the header checks.

Every HTTP request of a prodscan run, tlsscan's `GET /` included, says `User-Agent: prodscan/VERSION (tlsscan/VERSION)` (tlsscan alone says `tlsscan/VERSION`), so that the server's access logs show which tool sent it. Handshakes and TCP connects carry no User-Agent.

The paths go to the servlet port (9443 plus the offset) when the scanned port is another product port, such as the API gateway's. Admin paths and internal ports matter only from outside the DMZ, so without `--outside` those two findings are reported as unknown, not green.

**The port offset** comes from `--port-offset`, else `[server] offset` in the `--config` copy, else the distance of the scanned port from the product's default port (9447 means offset 4). The report says which. When the scanned port is not a product port (443 on a load balancer, say), the offset is unknown: 0 is assumed for the probes, and the default-ports check is not judged.

### The configuration review

It compares the copy with the defaults the product ships (its `repository/resources/conf/default.json`). It flags shipped passwords and keystores, the default admin and client credentials, plain-text secrets (a value that is not a `$secret{…}`, `$env{…}` or `$sys{…}` reference), secrets left in commented-out lines (which the cipher tool cannot encrypt), embedded H2 databases, database and LDAP connections without TLS or with a privileged account, the HTTP transport left on, the encryption key, and the product-specific settings in the table under [What is checked](#what-is-checked). It reads a copy of at most 4 MiB, and prints key paths (and line numbers, for commented-out lines), never values, even in error messages.

### Attestations

A TOML file you keep with your deployment's records. Start from `--attest-template`, which lists every check that has a manual part, with what to check and a read-only command for a VM and for Kubernetes:

```toml
product = "wso2-apim"

[checks."client-renegotiation"]
status = "done"                 # done, not-applicable or not-done
by = "ops team"                 # required for done and not-applicable
date = 2026-12-20               # a TOML date, required for done and not-applicable; never in the future
note = "JAVA_OPTS in the helm values, PR #123"
```

**Where to find the ids.** The HTML report shows every check's id and every finding's id, and each failed or to-do check gives the table that answers it: `[checks."id"]` for a check with a manual part, `[findings."id"]` to accept a red or orange finding behind it. Its summary table, at the top under the verdict, links each count to the checks it counts. `prodscan --kb-html` lists every check of every product, with the same tables. A check measured only by findings has no `[checks]` table: a scan answers it. An unknown id stops the run with a suggestion, and the error says when an id is of the other kind (a check id in a `[findings]` table, or the other way round). Keep `product = …` above the first table: in TOML, a key below a `[table]` line belongs to that table. `not-applicable` is accepted only for checks the report marks "applies only if …". A check that prodscan measures entirely cannot be attested: the line is ignored, with a note. **A measurement beats an attestation:** a check attested done whose finding is red or orange is *failed*, and the report shows the conflict. Never write a password, key or token in the file: an answer is "done", not a secret.

### Accepted risks

The same file records the risks you decide to live with for a while. A red or orange finding is accepted in a `[findings.<id>]` table, in the format of tlsscan's `--attest` file (see [tlsscan's readme](../readme.md#accepted-risks)), and the part of a check that is still to do with `status = "accepted-risk"`:

```toml
[findings."prod-plain-http"]
severity = "red"                # the worst severity accepted: orange or red
by = "security officer"
date = 2026-12-29
expires = 2027-06-30            # at most a year after date
reason = "Port 9763 is blocked by the perimeter firewall; HTTP stays on for the internal health checker"
ticket = "SEC-142"              # optional: the entry in your risk register

[checks."log-rotation"]
status = "accepted-risk"
by = "ops lead"
date = 2026-12-29
expires = 2027-06-30
reason = "Central log shipping replaces rotation on this VM"
```

An accepted finding keeps its severity in every report, but it no longer counts toward the verdict or the exit code. A check whose red and orange findings are all accepted, or whose open part is, is an *accepted risk* too: not done and not failed, shown in its own list with who accepted it, until when and why. The report shows the decision at both levels, under the same label: the finding in the findings' "Accepted risk" group (it decides the verdict), the check in the production checks' "Accepted risk" list (it decides the completion), each card linking to the other. An acceptance of a check covers only what is not measured. A red or orange finding behind it keeps the check failed, and the report says to accept the finding itself. An acceptance holds until the end of its `expires` day. After that, or if a finding gets worse than the severity accepted, it counts again and the check is failed or to do, with the reason. In a fleet run, a system's attestation file covers all its targets.

### Reading an attestation file without TOML

`prodscan --product wso2-is --attest answers.toml --attest-html answers.html` writes the file as a page for the people who review or approve it: the accepted risks with who accepted them, why and until when (with the days left, flagged in orange in the last 30 days and red once expired), the answers check by check, and the manual checks still open, with what each asks. It reads and checks the file as a run would, sends nothing and exits. `-` writes the page to stdout. The page shows what the file says: only a scan's report says whether a check is verified.

### The completion report

The HTML report shows its summary table at the top, under the verdict, and its checks after the findings; the JSON report holds it as `prod_setup`, and the end-of-run summary prints the table. Each check is:

- **failed**: a finding behind it is red or orange (with the fix number from the knowledge base);
- **to do**: not measured yet, with what would measure it (a scan of the product, `--config`, a scan from outside with `--outside`, or a scan of the gateway passed with `--with`), or its manual part is not attested;
- **accepted risk**: its red and orange findings, or what it still has to do, are accepted risks (see above). Counted in the total, not as done;
- **attested**, **verified + attested** or **verified**: done. The summary tables split done by evidence: *measured* (verified, or verified + attested: a scan saw it) and *attested* (someone's word only);
- **not applicable**, in one list of two kinds, each with its own column in the summary tables. Neither is counted in the total.
  - **not applicable (setup)**: measured. Every finding behind the check had nothing to judge on this server, as the scan saw it: no CBC suite in TLS 1.2 when TLS 1.2 is off, for example (tlsscan's "not applicable" outcomes). This needs the scan to have measured it. Nothing is assumed, and it beats an attestation. A check with a manual part stays to do until that part is attested. A check with some findings green and the rest not applicable is verified, and its reason names the rest. The summary tables count checks, not findings, so a line under them accounts for every finding the scan measured not applicable: the checks it is behind, with their status, or that no check of the product uses it.
  - **not applicable (attested)**: attested so, for a check that says "applies only if …". prodscan never decides this itself, since it cannot see the whole setup: a `deployment.toml` without an LDAP user store says nothing of the secondary user stores, saved in their own files. A red or orange finding behind the check still makes it failed.

`--deployment vm` or `--deployment k8s` keeps only the matching commands in the to-do list. `--compare` with an earlier `--json` report lists, besides the findings that changed, the checks whose status changed (progress, regress, new-evidence for a check that fails only through something the baseline could not see, such as a configuration copy it did not have: not a regression, and acceptance-ended for a check whose accepted risk expired or no longer covers a finding). The report format is described in [skills/choreo-prod-audit/references/report-format.md](../skills/choreo-prod-audit/references/report-format.md).

### Recomputing a report

Filling in the attest file is usually done after the scan, a few answers at a time. `--from REPORT.json` recomputes an earlier report with the attest file as it is now, without testing again and without sending anything: the findings stay as that scan measured them (the probes, the TLS tests and the configuration review it ran, including whether it ran from outside), and the attestations, the accepted risks, the `--with` reports and the knowledge base's fixes are applied again. The verdict, the exit code and the completion report are worked out from the result, so that a check measured then stays measured, and a check answered since moves to attested. The product comes from the earlier report: a different `--product` is refused, and so are a target and the options that say how to test or review (`--outside`, `--config`, `--port-offset`, `--try-default-credentials`, `--tests` and the other TLS options), and `--compare` (compare the earlier report itself). `--with` and `--deployment` work as in a scan.

The reports say first that this is a recompute, not a live test: the summary and the HTML report open with "Recomputed … no test was run and nothing was sent", the date of the scan and its age, and the JSON report has a `recomputed` block (the earlier report's path and SHA-256, the tool that scanned, when it was recomputed). `started` and `finished` stay the scan's, and so does `prod_setup.outside`; the probes and the review are not repeated (`prod_setup.probes` and `config` are null), but their notes are kept in `prod_setup.earlier_notes`. The HTML report has no Details section: it links to the earlier HTML report when one with the same name sits beside the JSON report. The reports are named `prodscan-recomputed-HOST-PORT-TIME.*` (`prodscan-recomputed-offline-PRODUCT-…` for an offline review), and a recomputed report can be recomputed again. The earlier report may have been edited: it is checked (another tool's report, or a finding id prodscan does not know, stops the run with exit code 3) and every value of it is cleaned before any report shows it. A fleet run does not take `--from`.

## Auditing a fleet

Most teams run many deployments and audit them regularly. An inventory file describes them all, and one command audits every one, with a summary of the whole fleet and a comparison with the previous run.

```toml
[defaults]
tests = ["all"]                     # tlsscan's TLS tests; the probes always run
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
name = "is-staging"
product = "wso2-is"
tests = ["certs"]
targets = ["https://is-staging.example.com:9443"]
```

```sh
prodscan --inventory-template > fleet.toml       # a commented file to start from
prodscan --inventory fleet.toml --dry-run        # check it, and list what a run would contact
prodscan --inventory fleet.toml                  # run it: progress, then a table; reports in reports/<run>/
prodscan --inventory fleet.toml --tag prod       # only the systems tagged prod (all tags given must match)
prodscan --inventory fleet.toml --select apim-prod-eu --parallel 2 -q
```

A fleet run prints the run directory, then each target as it starts (`apim-prod-eu [1/2] https://…`) with its steps, and each system's verdict and time, then a table of the systems. With `--parallel` above 1, every line starts with its system's name. `-q` prints one line per target tested and one per verdict, then the table. The reports always go to the run directory: `--html`, `--json` and `--compare` are for a single run, and `summary.json` in the run directory is the fleet's machine-readable summary.

- **Every system names its `product`.** `tests` lists only tlsscan's TLS tests; the probes and the certificate checks always run. A key a system sets replaces the one in `[defaults]` (lists are not merged): `tests = ["certs"]` on a system runs only the certificate checks there, whatever `[defaults]` says. Each report's run options say where every setting came from. Per system, `outside`, `port_offset` and `try_default_credentials` set what the options of a single run set.
- **Checked before anything is sent.** Unknown keys (with a suggestion), unknown products, components or tests, unreadable files, bad URLs, targets whose scheme does not carry HTTP, duplicate names and reports that would overwrite each other are all listed at once, and the run exits 3. Paths are relative to the inventory file.
- **No secrets, no fetching.** Keys that look like they hold a secret (`password`, `token`…) are refused, and so are target URLs with a user name or password (never quoted in the error). prodscan fetches no file itself (no `kubectl`, `ssh` or `scp`): your own job refreshes the `deployment.toml` copies, and the report warns when one is older than `max_config_age_days`.
- **`--dry-run`** lists every file a run would read, every port and path it would contact (including the default-credentials request, if `try_default_credentials = true`), and every report it would write, without sending anything, not even a DNS query. Use it to get a run approved.
- **One system, one completion report.** Each target gets its own JSON and HTML report; the system's completion report, built from all its targets, appears in each. The probes run once per host, with its first target that answers, and the configuration review is reported with the first target that answers. Each target's report calls its own findings "this scan" and names the other targets by URL: a check failed through the management port's finding says so in the gateway's report too, without linking to a card that report does not have.
- **Run directories are never reused**, and reports are written atomically. Each run directory also holds `summary.json` and an `index.html` linking to every report. A system that cannot be reached is reported as an error; the others still run.

## Exit codes

As tlsscan's: 0 all green, 1 some orange, 2 some red, 3 no verdict (usage error, an unreadable input, a scan failure, or nothing measured). They come from the measured findings only: a check that is to do or only attested never changes the code, a finding accepted as a risk does not count, and an offline run that measured nothing exits 3. A fleet run exits with the worst verdict of its systems, or 3 if any of them could not be concluded, so a partial fleet never passes a CI job.

## What is checked

The TLS and HTTP findings are tlsscan's: see [What is checked](../readme.md#what-is-checked) in its readme. prodscan adds the findings below, from the probes and from the `--config` review. When both see a problem, they report it under the same finding, with the evidence of each.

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
| Plain-text secrets (`prod-plaintext-secrets`) | a value in clear, instead of a `$secret{…}`, `$env{…}` or `$sys{…}` reference, for a key whose name ends in password, passwd, pwd, passphrase, secret, token, key, credential(s), connectionstring or authorization (case, `_` and `-` aside; not `consumer_key` or `public_key`), or a `[secrets]` value still in `[brackets]` (the cipher tool has not encrypted it) | | all references |
| Commented-out secrets (`prod-commented-secrets`) | a commented-out line (`# key = "value"`) gives such a key a value: the cipher tool encrypts only live values. Under a `[secrets]` header, live or commented out, only a `[bracketed]` value counts, whatever the key: any other is the cipher tool's output. Lines inside multi-line strings are text, not comments. Reported by line number and key name, never the value | the value (brackets aside) is one the shipped files carry as an example (`wso2carbon`, `admin`, `root`, `APIM+123`), which is public | none. Empty values, references and placeholders (`<…>`, `changeme`, `xxx`) are skipped |
| Data stores (`prod-datastore`) | a production database on embedded H2 (API Manager `apim_db`, `shared_db`; Identity Server `identity_db`, `shared_db`) | a JDBC URL without TLS or with TLS off, a privileged account (`root`, `sa`, `postgres`…), `ldap://` | external, over TLS, with an application account |
| Read-only user store (`prod-userstore-read-only`) | | an external LDAP or Active Directory user store connected read-write | no read-write LDAP or Active Directory user store in `deployment.toml`. That file holds only the primary user store, so the check also asks about the secondary ones; if no LDAP or Active Directory is used at all, attest it `not-applicable` |
| Encryption key (`prod-encryption-key`) | Identity Server: no `[encryption] key` (it then uses the key it ships with) or the shipped key | API Manager: no key (from 4.7.0 each node generates its own, which breaks clusters) | a key of your own |
| Try-It tool (`prod-tryit`) | | API Manager: not disabled | disabled |
| Script access (`prod-script-access`) | | API Manager: scripts may use any Java class, or a block list instead of an allow list | an allow list |
| Mediator access (`prod-mediator-access`) | | API Manager: no mediator allow list | an allow list |
| WSDL URL secret (`prod-wsdl-secret`) | | API Manager: shorter than 32 characters | 32 characters or more, or a reference. Not set: a note (needed only for SOAP WSDL URLs) |
| Sensitive query parameters (`prod-sensitive-query`) | | Identity Server: credentials accepted in query strings, or a restricted list that misses some | rejected |

Checks with no measurable part (OS hardening, log rotation, JVM flags, failover…) appear only in the completion report, as to do until attested. The checklists, probe profiles and fixes are in [prodscan/kb/](kb/README.md).

## How it works

- **On top of tlsscan.** prodscan runs tlsscan's scanner, then attaches its own data to the scan result through tlsscan's extension interface (`tlsscan/extension.py`): its rules run with tlsscan's, and its completion report becomes a section of tlsscan's JSON and HTML reports and of the summary printed at the end of a run. tlsscan imports nothing from prodscan. prodscan's knowledge base names tlsscan's products, and its fixes are added to them, so one report numbers both kinds of fixes.
- **The probes** (`prodscan/prodsetup.py`) reuse tlsscan's HTTP helpers (no redirects followed, only the response head read, server text cleaned the same way) and plain TCP connects. A TCP connect cannot tell which program listens on a port, and the findings say so.
- **The configuration review** (`prodscan/configreview.py`) is code, not TOML: one rule per finding, comparing the copy with the product's published defaults, following `$ref{…}` references, and recording key paths only.
- **The completion report** (`prodscan/completion.py`) merges this scan, the `--with` reports and the attestations. A fleet run (`prodscan/inventory.py`, `prodscan/bulk.py`) does the same for every system of an inventory, through the same code as a single run (`prodscan/run.py`).

## Limitations

- It covers WSO2 API Manager 4.6+ and Identity Server 7.1+, and only the security guideline pages, not the general deployment checklist.
- It sees what the network and one copy of `deployment.toml` show: other configuration files (`log4j2.properties`, `catalina-server.xml`, secondary user stores), JVM flags and the operating system are manual checks.
- From outside the DMZ, it can only test the paths and ports the knowledge base lists.
- Results reflect one IP address from one vantage point. Behind a load balancer, other nodes may be configured differently: audit each node, or each system of the fleet, separately.
- tlsscan's own [limitations](../readme.md#limitations) apply to the TLS part.

## Agent skill

[skills/choreo-prod-audit/](../skills/choreo-prod-audit/) is a skill in the open [Agent Skills format](https://agentskills.io/specification) (named after the vendor's new name, Choreo). It tells an assistant how to run prodscan, explain the completion report, walk you through the to-do list, help you fill the attestation file without ever asking for a secret value, and propose the knowledge-base fixes for the failed checks.

As in tlsscan's skill, the division of work is fixed. The assistant may run prodscan and, with your approval of each change and after a backup, edit configuration files in your project. It never runs anything on the server, never reads `deployment.toml` from it, never deploys or restarts the product, and adds `--outside` or `--try-default-credentials` only when you choose to. Copy or link the folder into your client's skills directory, and make sure `prodscan` is on the `PATH` the assistant uses, or that it can run `python3 -m prodscan` from this repository.

## Development

prodscan's tests are in `tests/prod/`, and run with tlsscan's: `.venv/bin/python -m unittest discover tests`. They cover the probes against local servers (including the one credentials request, sent only with the flag), the configuration review (asserting that no secret value from the file reaches any report), the attestation rules and check statuses, the knowledge base, the CLI options, fleet runs (validation before any socket is opened, a dry run that opens none, isolated failures, run directories never reused, comparison with the previous run), the skill, and the boundary between the two tools: tlsscan imports nothing from prodscan, and prodscan uses only tlsscan's public names. `prodscan --check-kb` validates both knowledge bases.
