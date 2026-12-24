"""Make text that came from the scanned server safe to print."""

from __future__ import annotations

MAX_VALUE = 200  # characters kept of a server-supplied value, after escaping


def clean_server_text(s: str, limit: int = MAX_VALUE) -> str:
    """Make text the server sent safe to print and to hand to other tools.

    HTTP heads are decoded as ISO-8859-1, so every byte becomes one character.
    Non-printable ones (C0 and C1 controls such as ESC and the single-byte CSI 0x9B,
    DEL, no-break space, soft hyphen) become visible \\xNN escapes, so a server cannot
    send terminal escape sequences into the report. A backslash becomes \\\\ so that
    the escapes stay unambiguous. The result is cut to `limit` characters.
    """
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else f"\\u{ord(ch):04x}")
    return truncate("".join(out), limit)


def truncate(text: str, limit: int = MAX_VALUE) -> str:
    """Cut already-cleaned text to `limit` characters, marking the cut with …"""
    return text if len(text) <= limit else text[:limit] + "…"
