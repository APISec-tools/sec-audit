> [!CAUTION]
>
> This tool is under active development and in early stages. 

# TLS Auditing and Reporting

tlsscan is a simple SSL Labs-style auditing tool for TLS servers. It reports which protocol versions a server accepts, which cipher suites it accepts for each version, whether it offers post-quantum (ML-KEM) key exchange, and whether its HTTP response headers give away the server software. 

Every result is sorted into a traffic-light report: **must change** (red), **could change** (orange) and **OK** (green), each with the evidence and a suggested fix. A skills is also available, allowing your favorite coding agent to help you fix the reported issues.

> [!IMPORTANT]
>
> **Only use this against a deployment/software you own or control.**

It uses only the Python 3.11+ standard library. It builds raw TLS ClientHello messages itself and reads only the server's first reply, so results do not depend on the local OpenSSL build: SSL 3.0, export ciphers, 3DES and PQC groups can all be tested from any machine. 

The header check is the one exception: it completes a normal handshake with Python's `ssl` module and sends one `GET /`.

## Setup

```sh
python3.11 -m venv .venv
.venv/bin/pip install -e .
```

After that, `.venv/bin/tlsscan` is on the venv's path. `python -m tlsscan` also works without installing.

## Usage

```sh
tlsscan example.com                      # full scan, coloured terminal report
tlsscan example.com:8443                 # other port (or -p 8443)
tlsscan https://example.com/path         # URLs are accepted
tlsscan example.com --html report.html   # also write a standalone HTML report
tlsscan example.com --json               # machine-readable output
tlsscan example.com --brief              # findings only, no detail tables
tlsscan example.com --tests pqc          # just the key exchange groups / PQC (fast)
tlsscan example.com --tests pqc,versions # combine tests: comma-separated
tlsscan example.com --tests http         # just the Server / X-Powered-By header check
tlsscan 10.0.0.5 --sni internal.example  # scan an IP but present a host name
```

`--tests` takes any combination of `versions` (protocol versions), `ciphers` (cipher suites per version, plus cipher order and DH size), `pqc` (TLS 1.3 key exchange groups, including post-quantum) and `http` (response headers), or `all`, the default. Protocol versions are always probed, because every test needs to know which versions work; their findings only appear when `versions` or `ciphers` is selected.

Other options: `--timeout` (seconds per connection, default 5), `--workers` (parallel connections, default 4; lower it for fragile servers), `--no-ciphers`, `--no-http` (skip the header check, e.g. for ports that are not HTTPS), `--no-color` (also honours `NO_COLOR`), `-q` (no progress line).

### Product-specific fixes

Tell tlsscan what runs on the port and the report adds the exact steps for that product. Each red or orange finding links to a "How to fix on <product>" section with the file to edit, the config snippet, caveats and the documentation page the fix comes from.

```sh
tlsscan apim.example.com:8243 --product wso2-apim          # component picked from the port (gateway)
tlsscan apim.example.com:443  --product wso2-apim:gateway  # behind a load balancer: name the component
tlsscan is.example.com:9443   --product wso2-is --html is-report.html
tlsscan --list-products                                    # what the knowledge base knows
tlsscan --check-kb --kb ~/company-tls-kb                   # validate your own entries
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
tlsscan app.example.com --product python:uvicorn --json > before.json
# ... change the configuration, restart the server ...
tlsscan app.example.com --product python:uvicorn --compare before.json
```

The report gains a "Changes since baseline" section, and `comparison` in JSON. Findings are matched by id and sorted into fixed, improved (red to orange), unchanged, worse (worse severity or a new finding) and not re-checked. A finding the rescan did not evaluate, for example because `--tests` left its test out, is "not re-checked", never "fixed". A baseline taken from a different host or port gives a warning.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | everything green |
| 1 | at least one orange finding, no red |
| 2 | at least one red finding |
| 3 | no verdict: the scan failed (DNS, connection, or no TLS on the port), no selected test reached a result (e.g. `--tests http` on a server that answered 503), the command line was invalid, or tlsscan hit an internal error. Codes 0 to 2 are only ever verdicts |

This makes it usable as a CI or monitoring gate, e.g. `tlsscan host --brief -q || alert`.

## What is checked

| Check | Red: must change | Orange: could change | Green: OK |
|---|---|---|---|
| SSL 3.0 / TLS 1.0 / TLS 1.1 | any enabled | | none enabled |
| TLS 1.2 | neither TLS 1.2 nor 1.3 | | enabled (or TLS 1.3 only) |
| TLS 1.3 | | not supported | supported |
| NULL, anonymous, EXPORT, RC4, DES suites | any accepted | | none |
| 3DES (Sweet32) | any accepted | | none |
| Forward secrecy | | static RSA/DH key exchange accepted | all suites ECDHE/DHE |
| CBC suites in TLS 1.2 | | any accepted | AEAD only |
| Cipher choice | | a client listing weak suites first gets a weak one | server picks a strong suite |
| DHE parameters | prime under 2048 bits | | 2048 bits or more |
| Mozilla Intermediate (v6.0) | | strong suites or groups Mozilla leaves out: DHE (TLS 1.2 suites and TLS 1.3 ffdhe groups), ARIA, Camellia, SEED, AES-CCM, pre-standard ChaCha20 | cipher suites match Mozilla Intermediate, or Modern for TLS 1.3 only |
| Post-quantum key exchange | | not offered, or only the obsolete Kyber draft | X25519MLKEM768 or another ML-KEM group |
| Server software in response headers | `Server`, `X-Powered-By`, `X-AspNet-Version` or `X-AspNetMvc-Version` contains a version number | a recognised product name (e.g. `WSO2 Carbon Server`, `ballerina`, `nginx`), or any `X-Powered-By` / `X-AspNet*` header | no such header, or a generic `Server` value. On a 502, 503 or 504 response this is reported as **unknown** instead |

The baseline is [Mozilla Server Side TLS 6.0](https://docs.tlsref.org/server-side-tls.html), Intermediate profile ([JSON](https://data.tlsref.org/guidelines/6.0.json)): TLS 1.2 and 1.3; for TLS 1.2 only ECDHE suites with AES-GCM or ChaCha20-Poly1305; key exchange groups X25519MLKEM768, x25519, secp256r1 and secp384r1; the client chooses the cipher. Its constants are in `tlsscan/constants.py` (`MOZILLA_*`). Two orange checks are stricter than Mozilla's wording, which simply leaves these suites out of its lists: CBC and suites without forward secrecy.

The rules live in `tlsscan/findings.py`, one small function each, so thresholds and wording are easy to change.

## How it works

- **Protocols**: one ClientHello per version, offering every known suite; a version counts as supported only if the server answers with that exact version.

- **Cipher suites**: offer all remaining suites, note the one the server picks, remove it and repeat until the server refuses. If a big hello is refused, the list is retried in chunks of 64, so a server that refuses large hellos is not mistaken for one that accepts none. Hellos between 256 and 511 bytes are padded to 512 with the padding extension, because at least one TLS implementation hangs on a ClientHello of that size ([RFC 7685, section 4](https://www.rfc-editor.org/rfc/rfc7685#section-4); OpenSSL added the same workaround in 1.0.1g for what its [changelog](https://raw.githubusercontent.com/openssl/openssl/OpenSSL_1_0_1-stable/CHANGES) calls the "TLS hang bug").

- **Cipher choice**: the accepted suites are offered once as found and once weakest-first. This shows whether the server imposes its own order, and whether a client can be steered to a weak suite.

- **Key exchange groups and PQC**: TLS 1.3 hellos offering a single group and no key share. A server that supports the group answers with a HelloRetryRequest naming it, so no ML-KEM key is ever generated. Tested: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, pure MLKEM512/768/1024, the obsolete X25519Kyber768Draft00, x25519, x448, secp256r1/384r1/521r1 and ffdhe2048/3072/4096.

- **DH size**: when DHE suites are accepted, the handshake is read up to the ServerKeyExchange to measure the prime.

- **Response headers**: one HTTPS `GET /` (certificate not verified, redirects not followed). Only the response head is read, and only the four headers above are kept, so cookies and page content never reach the report. Header values and the status line come from the server, so before any report sees them, non-printable characters become visible `\xNN` escapes and each value is cut to 200 characters (at most 16 such headers are kept). 

  This stops a hostile server or proxy from sending terminal escape sequences that retitle the terminal or overwrite report lines. Removing the `Server` header and setting it to a generic value are both green. A 502, 503 or 504 response is a gateway error (RFC 9110): a proxy answered because the application did not, so a missing or generic header proves nothing and the result is reported as unknown, in a separate section that does not change the verdict. A product name or version on such a response is still reported. If the HTTPS request fails, or the port does not answer HTTP, the result is also unknown. CDN values such as `cloudflare` are not product names in this sense and stay green. The list of recognised products is `_PRODUCT_RE` in `tlsscan/findings.py`.

  > [!TIP]
  >
  > If you choose to keep the Server header, set it to a true value (say Apache) when the server is Nginx for example. Just to confuse automated scanners a bit :-) Be smart about this and use credible values depending on the hosting platform (no IIS server on Linux!)

## Limitations

- (Coming soon) No certificate checks (chain, expiry, hostname, key type and size, lifetime), and no HSTS or OCSP stapling checks, though Mozilla's profile covers those. It only tests what is negotiated.
- The server's preferred order of key exchange groups is not measured; each group is probed on its own.
- The header check sees only the response to `GET /` on the scanned port. Behind a load balancer or CDN, that is the front end's header; error pages, other paths and the backend are not checked.
- No SSLv2, STARTTLS (SMTP/IMAP/etc.), or vulnerability probes such as Heartbleed or ROBOT. You can use [testssh](https://testssl.sh) for that.
- PSK, SRP and Kerberos suites (which need client credentials or tickets) and GOST suites (which need GOST server keys) are not tested.
- Results reflect one IP address from one vantage point. Behind a load balancer, other backends may be configured differently.
- Only scan servers you own or are authorised to test.

## Agent skill: let an AI assistant fix the configuration

[skills/tls-hardening/](skills/tls-hardening/) is a skill in the open [Agent Skills format](https://agentskills.io/specification): a folder containing `SKILL.md` (YAML frontmatter plus instructions) and a `references/` folder. Any assistant that supports the format can use it. It tells the assistant how to run tlsscan for a baseline, find the product in the code, apply only the knowledge-base fixes (citing each fix's source), and verify them with `--compare`.

The division of work is fixed in the skill. The assistant may run tlsscan and edit files. **You** start, stop and restart the server: the assistant asks you to restart it before each rescan and never does so itself. It also does not install packages or scan hosts you did not name.

The assistant asks before every file change. It shows the exact diff, and edits only the files you approve; approval of an earlier round does not carry over. Before changing a file, it copies it to `.tlsscan-backup/<date-time>/` at the project root, checks the copy, and lists every file in a `MANIFEST.txt` there. If the copy fails, the file is not edited. The backup folder holds a `.gitignore` with `*`, so git ignores it. When a round touches a sensitive file (a `.env`, a private key, or a configuration with passwords such as WSO2 `deployment.toml`), the plan also adds `.tlsscan-backup/` to the project's `.gitignore` and to the `.dockerignore` of each Docker build context, and the copy is made only after those entries are in place. Secret values are masked in plans and diffs. TLS settings, including environment variables such as `OPENSSL_CONF`, go only in files under version control (code, Dockerfile, compose file, launcher script), never in a gitignored `.env`, so every checkout and deployment gets them. Restoring from a backup also needs your approval, and the assistant never deletes backups. It does not use `sudo`: for files that need it, such as `/etc/nginx/nginx.conf`, it gives you the commands to run.

Where to put the folder depends on the client (each one documents its own skills directory). Copy or link the whole `tls-hardening` folder there, and make sure `tlsscan` is on the `PATH` the assistant uses, or that it can run `python3 -m tlsscan` from this repository.

## Development

```sh
.venv/bin/python -m unittest discover tests
```

Unit tests cover ClientHello encoding, ServerHello / HelloRetryRequest / alert parsing, cipher classification, every findings rule, the three renderers, and the knowledge base. Knowledge-base tests check that every built-in file validates, that each WSO2 product has a fix for every actionable finding, and cover override order, `extends`, component selection, error messages and HTML escaping. Skill tests check the frontmatter and size limits of the Agent Skills specification, and that the skill's references match the tool (every finding id, and the product and component ids). Compare tests cover baseline loading and the classification of changes. They need no network.

## License

Apache License 2.0. See [LICENSE](LICENSE).
