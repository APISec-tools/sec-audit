"""Rewrite absolute file:// URIs in a SARIF file as paths relative to a root.

Ruff writes absolute URIs (file:///home/runner/work/...). Code scanning links an
alert to a file by its path in the repository, so make every URI repo-relative.

Usage: python sarif_relative.py FILE.sarif ROOT
"""

import json
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


def relative(uri: str, root: Path) -> str:
    parts = urlsplit(uri)
    if parts.scheme != "file":
        return uri
    try:
        return Path(unquote(parts.path)).resolve().relative_to(root).as_posix()
    except ValueError:  # outside the checkout: leave it alone
        return uri


def walk(node, root: Path) -> None:
    if isinstance(node, dict):
        if isinstance(node.get("uri"), str):
            node["uri"] = relative(node["uri"], root)
        for value in node.values():
            walk(value, root)
    elif isinstance(node, list):
        for value in node:
            walk(value, root)


def main() -> None:
    path, root = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
    sarif = json.loads(path.read_text(encoding="utf-8"))
    walk(sarif, root)
    path.write_text(json.dumps(sarif), encoding="utf-8")


if __name__ == "__main__":
    main()
