"""Parse a Strict-Transport-Security header value (RFC 6797, section 6.1).

The value comes from the scanned server: the parser only reads it, never fails on
it, and reports what a browser would do with it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .text import clean_server_text

# token = 1*<any CHAR except CTLs or separators> (RFC 2616, section 2.2)
_TOKEN = re.compile(r"[!#$%&'*+\-.0-9A-Z^_`a-z|~]+")
_WS = " \t"
# The largest signed 64-bit integer: any longer string of digits is at least this
# much, and converting it would only cost time.
MAX_AGE_LIMIT = 2**63 - 1


@dataclass(frozen=True)
class HstsPolicy:
    valid: bool
    problem: str = ""              # why browsers ignore the header, when not valid
    max_age: int | None = None
    include_subdomains: bool = False
    preload: bool = False


def _invalid(problem: str) -> HstsPolicy:
    return HstsPolicy(False, problem)


def _char(c: str) -> str:
    return f'"{clean_server_text(c)}"'


def _name(name: str) -> str:
    """A directive name from the server, for a message: a token, so printable
    ASCII already, but of any length."""
    return name if len(name) <= 40 else name[:40] + "…"


def parse_hsts(value: str) -> HstsPolicy:
    """Directives separated by ";", names case-insensitive, each at most once,
    values a token or a quoted string; max-age required, as digits only. Unknown
    directives are ignored, as browsers must (RFC 6797, section 6.1)."""
    directives: dict[str, str | None] = {}
    pos, n = 0, len(value)

    def skip_ws() -> None:
        nonlocal pos
        while pos < n and value[pos] in _WS:
            pos += 1

    while True:
        skip_ws()
        if pos == n:
            break
        if value[pos] == ";":  # empty directive: allowed by the grammar
            pos += 1
            continue
        m = _TOKEN.match(value, pos)
        if not m:
            return _invalid(f"unexpected character {_char(value[pos])} where a directive "
                            "name should start")
        name, pos = m.group().lower(), m.end()
        skip_ws()
        arg = None
        if pos < n and value[pos] == "=":
            pos += 1
            skip_ws()
            if pos < n and value[pos] == '"':
                pos += 1
                chars = []
                while pos < n and value[pos] != '"':
                    if value[pos] == "\\" and pos + 1 < n:
                        pos += 1
                    chars.append(value[pos])
                    pos += 1
                if pos == n:
                    return _invalid(f"the quoted value of {_name(name)} is not closed")
                pos += 1
                arg = "".join(chars)
            else:
                m = _TOKEN.match(value, pos)
                if not m:
                    return _invalid(f"{_name(name)}= has no value")
                arg, pos = m.group(), m.end()
            skip_ws()
        if name in directives:
            return _invalid(f"the {_name(name)} directive appears more than once")
        directives[name] = arg
        if pos < n and value[pos] != ";":
            return _invalid(f"unexpected character {_char(value[pos])} after the "
                            f"{_name(name)} directive")

    if "max-age" not in directives:
        return _invalid("there is no max-age directive, which is required")
    age = directives["max-age"]
    # isascii(): str.isdigit() also accepts other scripts' digits, which are not DIGIT
    if age is None or not (age.isascii() and age.isdigit()):
        return _invalid("max-age must be a whole number of seconds")
    digits = age.lstrip("0") or "0"
    max_age = MAX_AGE_LIMIT if len(digits) > 19 else min(int(digits), MAX_AGE_LIMIT)
    if directives.get("includesubdomains") is not None:
        return _invalid("includeSubDomains takes no value")
    return HstsPolicy(True, max_age=max_age,
                      include_subdomains="includesubdomains" in directives,
                      preload="preload" in directives)
