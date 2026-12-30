# prodscan knowledge base

This folder holds, per product, what prodscan audits a deployment against: the vendor's production security guidelines as a list of **checks**, what the network probes look at, and the fixes for the `prod-*` findings. The completion report counts against the list of checks: each one is verified by prodscan, attested by the user, failed, or still to do (see the [prodscan readme](../README.md) for how users run it).

Built in: `wso2-apim` (API Manager 4.x), `wso2-is` (Identity Server 7.x), and the shared stack `wso2-carbon`, which holds the checks and probes the two have in common.

**Built on tlsscan's knowledge base.** A product file here names a product of tlsscan's knowledge base (`tlsscan/kb/`) by its `id`. prodscan takes the product's name, versions and components from there, and adds this file's fixes to it when it loads, so a report numbers the TLS fixes and the production-setup fixes together. TLS fixes stay in tlsscan's files ([tlsscan/kb/README.md](../../tlsscan/kb/README.md)); the fixes here may name only `prod-*` findings, and a fix id tlsscan's file already uses for the product is an error.

## Adding a product

1. Make sure tlsscan's knowledge base has the product (with its components), or add it there first.
2. Read the vendor's production security guidelines, and its pages on default ports, keystores and credentials.
3. Create `<product-id>.toml` here (format below): one check per guideline, the profile the probes need, and a fix for every `prod-*` finding the checks name.
4. Run `prodscan --kb <your-dir> --check-kb`. It reports format errors in both knowledge bases, and the `prod-*` findings that have no fix yet. `prodscan --kb <your-dir> --kb-html checklists.html` shows the result as a page: an index, then per product every check (shared ones say which file they come from), what the probes contact and every fix a report can show, with a search box and filters (product, checks or fixes or probes, section, measured or by hand).
5. Audit a local, throwaway instance with `prodscan https://localhost:9443 --product <id>`, and check that the probes and the statuses say what you expect.

### Where files can live

Later locations override earlier ones by product id, so an organisation can correct or extend a built-in checklist without forking it.

1. `prodscan/kb/` (built in)
2. `~/.config/prodscan/kb/`
3. every directory in `$PRODSCAN_KB` (separated by `:` on macOS/Linux, `;` on Windows)
4. every `--kb DIR` on the command line

Subfolders are searched too. tlsscan's own locations (`~/.config/tlsscan/kb/`, `$TLSSCAN_KB`, and prodscan's `--tls-kb DIR`) apply to the products themselves.

## File format

```toml
[product]
id = "wso2-apim"                   # a product of tlsscan's knowledge base
extends = ["wso2-carbon"]          # optional: inherit checks and profile from other files here
reviewed = "2026-12-26"            # when you last checked the entries against the guidelines
# name = "..."                     # optional for a product: defaults to tlsscan's name

[prod_setup]                       # what the network probes look at (below)

[[prod_checks]]                    # one per guideline (below)

[[fixes]]                          # as in tlsscan's files, for prod-* findings only
id = "apim-tryit"
findings = ["prod-tryit"]
title = "Disable the Try-It tool"
file = "<APIM_HOME>/repository/conf/deployment.toml"
snippet = '''...'''
source = "https://..."
```

A shared file has `kind = "stack"` and a `name`, needs no tlsscan product, and holds no fixes: put them in each product file. A `[[components]]` table is an error here: components are tlsscan's. `--check-kb` reports unknown keys, so typos don't go unnoticed.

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

- A check needs `id`, `section`, `title`, `source`, and `verified_by`, `manual` or both. `verified_by` may name tlsscan's finding ids (such as `cert-key` or `hsts`) and prodscan's `prod-*` ids. A check with only `verified_by` is fully automated: users cannot attest it. `vm` and `k8s` are read-only commands for the user to run, for the manual part; never commands that change the system, and never ones that print secrets (for example, `grep` one field rather than `cat` a file that also holds tokens).
- **Check ids are a contract**: users keep attestation files that name them. Do not rename one; replace it with a new id only when the guideline itself changed.
- **Every `prod-*` finding a product's checks name in `verified_by` needs a fix** (`[[fixes]]`), so that a failed check always points to how to fix it. Fixes are not inherited along this folder's `extends`: each file's fixes are added to the tlsscan product of the same id, and a report looks for them along *tlsscan's* `extends` for that product. So a fix counts if it is in the product's own file here, or in a prodscan file of a product that the tlsscan product extends. A file `my-apim` that extends `wso2-apim` here inherits its checks and profile, but not its fixes, unless tlsscan's `my-apim` also extends `wso2-apim`. `--check-kb` lists the gaps, and the built-in files are tested to have none.
- `vm` and `k8s` appear in the report's to-do list and in the file `--attest-template` prints; `--deployment vm` or `k8s` (or a fleet system's `deployment`) shows only one of them. `manual` is what the user attests: write it so that a yes or no answers it.
- `component` must be one of the product's components in tlsscan's knowledge base.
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

Profiles merge along `extends`, the product's own values winning: ports by number, paths by path, `guidelines` and default certificates added up. A product with checks needs a profile with a `base_port` and at least one `tls` port somewhere in its lineage. Every entry needs a `source`. Test what you can on a local, throwaway instance and say so in `notes`.

`config_rules` names a rule set of `prodscan/configreview.py`, the offline review of a copy of the product's `deployment.toml`. The rules are code, not TOML: they compare values with the product's published defaults (its `repository/resources/conf/default.json`) and report key paths, never values. A rule set that adds a finding id needs a check in the product's catalogue that names it in `verified_by` (tested).

### Finding ids

Fixes and checks can name these ids. They are measured by the network probes, or by the review of a copied `deployment.toml`. tlsscan's finding ids are listed in [tlsscan/kb/README.md](../../tlsscan/kb/README.md#finding-ids); checks may name them in `verified_by`, but their fixes belong in tlsscan's files.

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
| `prod-commented-secrets` | a commented-out line of the configuration holds a secret, which the cipher tool cannot encrypt |
| `prod-datastore` | an embedded H2 database, a database or LDAP connection without TLS, or a root-like account |
| `prod-userstore-read-only` | an external user store is connected read-write |
| `prod-encryption-key` | no symmetric encryption key is configured |
| `prod-tryit` | the Try-It tool is enabled |
| `prod-script-access` | scripts can reach any Java class or method |
| `prod-mediator-access` | mediator access control is not configured |
| `prod-wsdl-secret` | no WSDL URL generation secret, or one shorter than 32 characters |
| `prod-sensitive-query` | credentials are accepted in query strings |

### Writing good entries

- **Cite the page you used.** Every check, port, path, certificate and fix needs a `source`. Use `notes` for anything you inferred or tested yourself rather than read in the docs, and say so, e.g. "Tested locally on API Manager 4.6.0".
- **Update `reviewed`** when you recheck the entries against the guidelines.
- **Write the checks as the guideline does.** One check per guideline item, with the page's title; the report's totals are only as meaningful as the catalogue is complete.
- **Probes stay read-only.** Paths are fixed, without query strings; the credentials probe is one request to an endpoint that only reads. Never add a probe that changes the server or sends a secret other than the product's published default.
