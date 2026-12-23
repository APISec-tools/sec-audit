# Mapping a stack to a tlsscan product id

`tlsscan --list-products` is the authoritative list: it shows each product id, its components and their ports, including products from the user's own knowledge-base directories. Use this table to recognise the stack from the code, then confirm the id there.

Pass the product as `--product ID` or `--product ID:COMPONENT`. If the scanned port is listed for a component, tlsscan picks that component itself. Name the component when the port is different, for example behind a port mapping, or when the product has no ports (Python).

| What you find in the project | Product | Component |
|---|---|---|
| `uvicorn.run(...)`, `uvicorn` in requirements or a lock file, or a `uvicorn app:app` command | `python` | `uvicorn` |
| `gunicorn.conf.py`, `gunicorn` in requirements, or a `gunicorn` command with `--certfile` | `python` | `gunicorn` |
| `ssl.SSLContext` or `ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)` used by `http.server`, asyncio or socket servers | `python` | `stdlib` |
| `repository/conf/deployment.toml` in a WSO2 API Manager distribution (`wso2am-*`) | `wso2-apim` | `management` (port 9443) or `gateway` (port 8243) |
| `repository/conf/deployment.toml` in a WSO2 Identity Server distribution (`wso2is-*`) | `wso2-is` | `https` (port 9443) |
| `Ballerina.toml` and `.bal` files that declare an `http:Listener` with `secureSocket` | `wso2-integrator-ballerina` | none |
| `nginx.conf` or files under `conf.d/` with `ssl_certificate` | `nginx` | none |
| `httpd.conf`, `ssl.conf` or a VirtualHost with `SSLEngine on` | `apache-httpd` | none |
| Another Java server whose TLS runs on the JDK provider (SSLContext / SSLServerSocket, Tomcat JSSE connector) | `java-jsse` | none |

Notes:

- **Several servers in one project:** fix the one that listens on the scanned port. A uvicorn app behind nginx is scanned as nginx.
- **No row matches:** scan without `--product`. Each finding's `fix` text still applies.
- **Organisation entries:** they come from `~/.config/tlsscan/kb`, `$TLSSCAN_KB` or `--kb DIR`, and override the built-in entries by product id. Use the same `--kb` option on every scan.
