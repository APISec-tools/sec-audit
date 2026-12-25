"""Write a flat "coverage | NN%" SVG badge from coverage.py's JSON report.

Usage: python coverage_badge.py coverage.json coverage.svg

Standard library only, so the CI job that publishes the badge needs no packages.
"""

import json
import sys
from pathlib import Path

# (minimum percent, colour): the shields.io palette.
COLOURS = ((90, "#4c1"), (80, "#97ca00"), (70, "#a4a61d"), (60, "#dfb317"),
           (50, "#fe7d37"), (0, "#e05d44"))


def text_width(text: str) -> int:
    """Approximate width in pixels of `text` in 11px Verdana."""
    return sum(4 if c in "1.:;!|il" else 9 if c in "%mw" else 7 for c in text) + 10


def badge(label: str, value: str, colour: str) -> str:
    lw, vw = text_width(label), text_width(value)
    w = lw + vw
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{label}: {value}">
<title>{label}: {value}</title>
<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
<clipPath id="r"><rect width="{w}" height="20" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#555"/><rect x="{lw}" width="{vw}" height="20" fill="{colour}"/><rect width="{w}" height="20" fill="url(#s)"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="{lw / 2}" y="15" fill="#010101" fill-opacity=".3">{label}</text><text x="{lw / 2}" y="14">{label}</text>
<text x="{lw + vw / 2}" y="15" fill="#010101" fill-opacity=".3">{value}</text><text x="{lw + vw / 2}" y="14">{value}</text>
</g>
</svg>
"""


def main() -> None:
    report, out = Path(sys.argv[1]), Path(sys.argv[2])
    percent = float(json.loads(report.read_text(encoding="utf-8"))["totals"]["percent_covered"])
    if not 0 <= percent <= 100:
        sys.exit(f"coverage_badge: percent out of range: {percent}")
    colour = next(c for floor, c in COLOURS if percent >= floor)
    out.write_text(badge("coverage", f"{int(percent)}%", colour), encoding="utf-8")
    print(f"coverage {percent:.1f}% -> {out}")


if __name__ == "__main__":
    main()
