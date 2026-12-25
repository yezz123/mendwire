"""Draws the logo of Mendwire: two stitches of wire that make an M.

    uv run --no-project --with 'fonttools[woff]' python docs/logo/draw.py

The petals overlap, and each overlap has a color of its own instead of being
transparent, so that the mark looks the same on every background. The name is set
in Outfit (SIL Open Font License 1.1) and saved as outlines, so no page needs the
font. It is read from the packages of the dashboard: run `make dashboard` first.
"""

import math
import pathlib
import subprocess

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

HERE = pathlib.Path(__file__).parent
DASHBOARD = HERE.parent.parent / "dashboard"
ACCESS = HERE.parent.parent / "internal/access"
FONT = DASHBOARD / "node_modules/@fontsource-variable/outfit/files/outfit-latin-wght-normal.woff2"

# Petal, overlap and name, for light and dark backgrounds and in one color.
COLORS = {
    "light": ("#f78b86", "#d8433f", "#1c1917"),
    "dark": ("#f97070", "#ffc6c2", "#f6f2ef"),
}


def number(value):
    return f"{value:.2f}".rstrip("0").rstrip(".")


def petal(ax, ay, bx, by, width, lean):
    """A petal from a to b. Its widest part is nearer to the top of the M."""
    length = math.hypot(bx - ax, by - ay)
    ux, uy = (bx - ax) / length, (by - ay) / length

    def at(along, aside):
        x = ax + ux * length * along - uy * aside
        y = ay + uy * length * along + ux * aside
        return f"{number(x)} {number(y)}"

    side, first, second = width * 2 / 3, 0.22 + lean, 0.78 + lean
    return (
        f"M{at(0, 0)}C{at(first, side)} {at(second, side)} {at(1, 0)}"
        f"C{at(second, -side)} {at(first, -side)} {at(0, 0)}Z"
    )


PETALS = [
    petal(7.5, 88, 33.5, 11, 26.5, 0.1),
    petal(33.5, 11, 57, 86, 26.5, -0.1),
    petal(43, 86, 66.5, 11, 26.5, 0.1),
    petal(66.5, 11, 92.5, 88, 26.5, -0.1),
]


def mark(fill, overlap, name="m"):
    """The mark in a square of 100. Each petal cuts its shape out of the one before it."""
    cuts = "".join(f'<clipPath id="{name}{i}"><path d="{PETALS[i]}"/></clipPath>' for i in range(3))
    petals = "".join(PETALS)
    overlaps = "".join(f'<path clip-path="url(#{name}{i})" d="{PETALS[i + 1]}"/>' for i in range(3))
    return f'<defs>{cuts}</defs><path fill="{fill}" d="{petals}"/><g fill="{overlap}">{overlaps}</g>'


def word(text, weight, size, tracking):
    """The outlines of a text, and how wide it is."""
    font = instantiateVariableFont(TTFont(FONT), {"wght": weight})
    glyphs, names, scale = font.getGlyphSet(), font.getBestCmap(), size / font["head"].unitsPerEm
    pen, x = SVGPathPen(glyphs, ntos=number), 0
    for letter in text:
        glyph = glyphs[names[ord(letter)]]
        glyph.draw(TransformPen(pen, (scale, 0, 0, -scale, x, 0)))
        x += glyph.width * scale + tracking * size
    return pen.getCommands(), x - tracking * size


def svg(width, height, body, label="Mendwire"):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="{label}" '
        f'viewBox="0 0 {number(width)} {number(height)}">{body}</svg>\n'
    )


def main():
    outlines, width = word("Mendwire", 600, 84, -0.025)
    for theme, (fill, overlap, ink) in COLORS.items():
        (HERE / f"mark-{theme}.svg").write_text(svg(100, 100, mark(fill, overlap)))
        name = f'<path fill="{ink}" transform="translate(114 79)" d="{outlines}"/>'
        (HERE / f"mendwire-{theme}.svg").write_text(svg(114 + width + 6, 100, mark(fill, overlap) + name))
    # The icon of the dashboard's page follows the browser.
    (light, shade, _), (dark, glow, _) = COLORS["light"], COLORS["dark"]
    style = (
        f"<style>.a{{fill:{light}}}.b{{fill:{shade}}}"
        f"@media(prefers-color-scheme:dark){{.a{{fill:{dark}}}.b{{fill:{glow}}}}}</style>"
    )
    icon = mark("", "").replace('path fill=""', 'path class="a"').replace('g fill=""', 'g class="b"')
    (DASHBOARD / "app/icon.svg").write_text(svg(100, 100, style + icon))
    # GitHub takes no SVG for the picture of an app, and shows it in a white circle.
    picture = f'<rect width="100" height="100" fill="#fff"/><g transform="translate(14 14.2) scale(.72)">{mark(light, shade)}</g>'
    draw = f'require("sharp")(Buffer.from(process.argv[1]), {{density: 288}}).resize(400).flatten().png({{palette: true}}).toFile(process.argv[2])'
    subprocess.run(["bun", "-e", draw, svg(100, 100, picture), ACCESS / "logo.png"], cwd=DASHBOARD, check=True)


main()
