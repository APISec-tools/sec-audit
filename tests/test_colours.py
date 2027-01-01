"""The reports must read the same to a colour-blind reader: a palette whose levels stay
apart under each kind of colour blindness and meet WCAG AA contrast, and a shape beside
every colour, so that colour is never the only cue."""

import math
import re
import unittest

from tests.test_accept import TODAY, acceptance, scan
from tlsscan.accept import apply_acceptances
from tlsscan.findings import Severity, evaluate
from tlsscan.kb import BUILTIN_DIR, KnowledgeBase, annotate
from tlsscan.report import CSS, MARK_WORDS, MARKS, Style, render_html, render_summary, sev_tag

# Machado, Oliveira and Fernandes (2009), full severity, applied to linear RGB
CVD = {"protanopia": ((0.152286, 1.052583, -0.204868), (0.114503, 0.786281, 0.099216),
                      (-0.003882, -0.048116, 1.051998)),
       "deuteranopia": ((0.367322, 0.860646, -0.227968), (0.280085, 0.672501, 0.047413),
                        (-0.011820, 0.042940, 0.968881)),
       "tritanopia": ((1.255528, -0.076749, -0.178779), (-0.078411, 0.930809, 0.147602),
                      (0.004733, 0.691367, 0.303900))}


def rgb(hex_: str) -> tuple[float, ...]:
    """Linear RGB, 0 to 1."""
    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    return tuple(lin(int(hex_[i:i + 2], 16) / 255) for i in (1, 3, 5))


def luminance(c) -> float:
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def contrast(a, b) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def lab(c) -> tuple[float, float, float]:
    c = tuple(min(1.0, max(0.0, x)) for x in c)
    x = (0.4124 * c[0] + 0.3576 * c[1] + 0.1805 * c[2]) / 0.95047
    y = luminance(c)
    z = (0.0193 * c[0] + 0.1192 * c[1] + 0.9505 * c[2]) / 1.08883
    f = lambda t: t ** (1 / 3) if t > 0.008856 else 7.787 * t + 16 / 116  # noqa: E731
    return 116 * f(y) - 16, 500 * (f(x) - f(y)), 200 * (f(y) - f(z))


def seen_as(c, m):
    return tuple(sum(m[i][j] * c[j] for j in range(3)) for i in range(3))


def palette() -> dict[str, tuple[float, ...]]:
    root = re.search(r":root\{([^}]*)\}", CSS).group(1)
    return {k: rgb(v) for k, v in re.findall(r"--([\w-]+):(#[0-9a-f]{6})", root)}


WHITE = rgb("#ffffff")


class PaletteTests(unittest.TestCase):
    def setUp(self):
        self.p = palette()

    def test_every_level_meets_wcag_aa(self):
        # Coloured text on the page, the cards and its own tag; white text on its pill
        for level in ("red", "orange", "green", "grey"):
            c = self.p[level]
            for bg_name, bg in (("white", WHITE), ("page", self.p["bg"])):
                self.assertGreaterEqual(contrast(c, bg), 4.5, f"{level} on {bg_name}")
            if f"{level}-bg" in self.p:
                self.assertGreaterEqual(contrast(c, self.p[f"{level}-bg"]), 4.5, f"{level} tag")

    def test_levels_stay_apart_for_colour_blind_readers(self):
        # CIE76 distance as seen with each kind of colour blindness. Red and orange are
        # the closest (both dark, so that both have contrast): their shapes tell them apart.
        least = {("red", "green"): 25, ("orange", "green"): 25, ("red", "orange"): 15}
        for (a, b), floor in least.items():
            for kind, m in CVD.items():
                d = math.dist(lab(seen_as(self.p[a], m)), lab(seen_as(self.p[b], m)))
                self.assertGreaterEqual(d, floor, f"{a}/{b} under {kind}: {d:.1f}")


class ShapeTests(unittest.TestCase):
    def setUp(self):
        self.r = scan()
        self.findings = evaluate(self.r)
        apply_acceptances(self.findings, {"server-header": acceptance(severity=Severity.MUST)},
                          TODAY)

    def test_every_level_has_its_own_shape(self):
        self.assertEqual(len(set(MARKS.values())), len(MARKS))
        self.assertEqual(set(MARK_WORDS), set(MARKS))

    def test_every_finding_card_and_group_starts_with_its_shape(self):
        page = render_html(self.r, self.findings)
        cards = re.findall(r"<div class='card (\w+)' id='finding-[^']*'><h3>(.{0,60})", page)
        self.assertTrue(cards)
        for colour, h3 in cards:
            # a light card is a check with nothing to judge here: "–", as in prodscan
            shape = "–" if colour == "none" else MARKS[colour]
            self.assertTrue(h3.startswith(f"<i class='mark {colour}' aria-hidden='true'>"
                                          f"{shape}</i>"), h3)
        for colour, h2 in re.findall(r"<h2 id='group-\w+' class='(\w+)'>(.{0,60})", page):
            self.assertTrue(h2.startswith(f"<i class='mark {colour}'"), h2)
        pill = page.split("<span class='pill ")[1].split("</span>")[0]
        self.assertIn(f">{MARKS['orange']}</i>Could change", pill)

    def test_fix_tags_carry_a_shape_and_a_word(self):
        tag = sev_tag("red", "<Server> shown")
        self.assertIn(f">{MARKS['red']}</i><span class=\"sr\">must change: </span>&lt;Server&gt;", tag)
        kb = KnowledgeBase.load(dirs=[BUILTIN_DIR])
        sel = kb.select("nginx", 443)
        findings = evaluate(self.r)
        annotate(findings, kb, sel)
        resolves = render_html(self.r, findings, sel).split("<p class='resolves'>")[1:]
        self.assertTrue(resolves)
        for part in resolves:
            for colour in re.findall(r'<span class="tag (\w+)">', part.split("</p>")[0]):
                self.assertIn(MARK_WORDS[colour], part)

    def test_the_console_shows_a_shape_per_level_in_colour(self):
        st = Style(True)
        shapes = {re.sub(r"\033\[[\d;]*m", "", st.badge(s)) for s in Severity}
        self.assertEqual(len(shapes), len(Severity))
        text = re.sub(r"\033\[[\d;]*m", "", render_summary(self.r, self.findings, colour=True))
        accepted = next(line for line in text.splitlines() if "(server-header:" in line)
        could = next(line for line in text.splitlines() if "(cbc)" in line)
        self.assertNotEqual(accepted.split()[0], could.split()[0])


if __name__ == "__main__":
    unittest.main()
