"""The actaudit banner: a giant watching eye over the name.

`actaudit banner` draws it in the terminal: pixel art in 24-bit colour, two pixels per character cell with "▀"
(foreground = upper pixel, background = lower), animated on an interactive terminal, and plain ASCII where colour
isn't available. `actaudit banner --svg FILE` writes the vector version used in the README.
"""

from __future__ import annotations

import math
import shutil
import sys
import time
from collections.abc import Callable
from typing import TextIO

from . import __version__

Color = tuple[int, int, int]
Grid = list[list["Color | None"]]

BRAND = ((0, 255, 200), (40, 160, 255), (150, 90, 255), (255, 60, 170))  # cyan -> blue -> violet -> pink
SCLERA: Color = (226, 230, 245)
PUPIL: Color = (4, 4, 12)
LIMBUS: Color = (22, 16, 48)
GLINT: Color = (255, 255, 255)
GREY: Color = (120, 130, 150)
TAGLINE = f"static security auditor for GitHub Actions  ·  v{__version__}"

LETTERS = {
    "A": [" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "C": [" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
    "U": ["██╗   ██╗", "██║   ██║", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "D": ["██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "],
    "I": ["██╗", "██║", "██║", "██║", "██║", "╚═╝"],
}


def gradient(t: float) -> Color:
    t = max(0.0, min(1.0, t))
    seg = t * (len(BRAND) - 1)
    i = min(int(seg), len(BRAND) - 2)
    f = seg - i
    a, b = BRAND[i], BRAND[i + 1]
    return (round(a[0] + (b[0] - a[0]) * f), round(a[1] + (b[1] - a[1]) * f), round(a[2] + (b[2] - a[2]) * f))


def shade(c: Color, k: float) -> Color:
    return (max(0, min(255, round(c[0] * k))), max(0, min(255, round(c[1] * k))), max(0, min(255, round(c[2] * k))))


def mix(a: Color, b: Color, t: float) -> Color:
    t = max(0.0, min(1.0, t))
    return (round(a[0] + (b[0] - a[0]) * t), round(a[1] + (b[1] - a[1]) * t), round(a[2] + (b[2] - a[2]) * t))


class Eye:
    """An almond eye with a glowing iris, lashes and an aura, drawn on a pixel grid. `scale` 1 is 90x46 pixels."""

    def __init__(self, scale: float = 1.0):
        s = self.s = scale
        self.width = round(90 * s)
        self.height = round(46 * s) // 2 * 2  # even: two pixels per terminal row
        self.cx, self.cy = self.width / 2, 25.0 * s
        self.half_width = 38.0 * s
        self.upper, self.lower = 15.5 * s, 14.0 * s  # lid heights at the centre, fully open
        self.radius = 16.5 * s  # a little larger than the opening, so the lids cut the iris: a hard stare

    def lids(self, x: float, openness: float) -> tuple[float, float]:
        s = max(0.0, 1 - (x / self.half_width) ** 2) ** 0.85
        return -self.upper * openness * s, self.lower * openness * s

    def lashes(self, openness: float) -> set[tuple[int, int]]:
        """Upper lashes: short strokes splaying outward from the lid line."""
        pixels: set[tuple[int, int]] = set()
        w = self.half_width
        for i in range(13):
            x0 = -0.82 * w + i * (1.64 * w / 12)
            top, _ = self.lids(x0, openness)
            dx, dy = x0 / w * 0.9, -1.0
            norm = math.hypot(dx, dy)
            dx, dy = dx / norm, dy / norm
            length = (3.0 + 3.0 * (1 - abs(x0) / w)) * self.s
            for step in range(int(length * 4) + 1):
                t = step / 4
                px, py = x0 + dx * t + self.cx, top - 1.5 * self.s + dy * t + self.cy
                for wx in range(max(1, round(self.s - 0.2))):  # thicker strokes when scaled up
                    pixels.add((int(px) + wx, int(py)))
        return pixels

    def iris(self, dx: float, dy: float) -> Color | None:
        """Iris, pupil and glints, relative to the iris centre; None outside the iris."""
        r = math.hypot(dx, dy)
        rn = r / self.radius
        if rn >= 1:
            return None
        s = self.s
        if math.hypot(dx + 5.5 * s, dy + 5.5 * s) < 2.3 * s or math.hypot(dx - 4.5 * s, dy - 4.0 * s) < 1.0 * s:
            return GLINT
        if rn < 0.36:
            return PUPIL
        if rn < 0.42:
            return mix((0, 255, 225), (0, 200, 210), (rn - 0.36) / 0.06)  # glowing pupil edge
        angle = math.atan2(dy, dx)
        fibres = 0.80 + 0.20 * math.sin(angle * 28 + 3 * math.sin(angle * 7))
        if abs(rn - 0.62) < 0.035:
            fibres *= 1.25  # collarette
        color = shade(gradient((rn - 0.42) / 0.50), fibres)
        if rn > 0.88:
            color = mix(color, LIMBUS, (rn - 0.88) / 0.10)
        return color

    def pixel(self, px: int, py: int, openness: float, gaze: float, lashes: set[tuple[int, int]],
              *, with_iris: bool = True, lid_shadow: bool = True) -> Color | None:
        s, w = self.s, self.half_width
        x, y = px + 0.5 - self.cx, py + 0.5 - self.cy
        top, bottom = self.lids(x, openness)
        if abs(x) < w and top < y < bottom:
            k = min(1.0, 0.42 + (y - top) / (7 * s)) * min(1.0, 0.72 + (bottom - y) / (8 * s)) if lid_shadow else 1.0
            if with_iris:
                color = self.iris(x - gaze * s, y - 0.5 * s)
                if color is not None:
                    return color if color == GLINT else shade(color, k)
            corner = 0.78 + 0.22 * max(0.0, 1 - (x / w) ** 2)
            return shade(SCLERA, k * corner)
        if (px, py) in lashes:
            return shade(gradient((x + w) / (2 * w)), 0.95)
        if abs(x) >= w:
            d, above = math.hypot(abs(x) - w, y), y < 0
        else:
            d, above = (top - y, True) if y <= top else (y - bottom, False)
        if d <= 1.3 * s:  # the lid line, in the brand gradient
            return shade(gradient((x + w) / (2 * w)), 1.0 if above else 0.65)
        if d <= 7 * s:  # a soft glow around the eye
            glow = (1 - (d - 1.3 * s) / (5.7 * s)) ** 2 * 0.42
            if glow > 0.05:
                return shade(gradient((x + w) / (2 * w)), glow)
        return None

    def grid(self, openness: float = 1.0, gaze: float = 0.0, **options: bool) -> Grid:
        lashes = self.lashes(openness)
        return [[self.pixel(px, py, openness, gaze, lashes, **options) for px in range(self.width)]
                for py in range(self.height)]

    def iris_grid(self) -> Grid:
        """Just the iris, centred, unclipped by the lids (the SVG clips and moves it)."""
        return [[self.iris(px + 0.5 - self.cx, py + 0.5 - self.cy - 0.5 * self.s) for px in range(self.width)]
                for py in range(self.height)]


# ── terminal output ──────────────────────────────────────────────────────────────────────────────

def _fg(c: Color) -> str:
    return f"\x1b[38;2;{c[0]};{c[1]};{c[2]}m"


def _bg(c: Color) -> str:
    return f"\x1b[48;2;{c[0]};{c[1]};{c[2]}m"


RESET = "\x1b[0m"


def ansi_rows(grid: Grid) -> list[str]:
    rows = []
    for py in range(0, len(grid), 2):
        line = []
        for top, bottom in zip(grid[py], grid[py + 1], strict=True):
            if top is None and bottom is None:
                line.append(" ")
            elif bottom is None:
                line.append(f"{_fg(top)}▀{RESET}")
            elif top is None:
                line.append(f"{_fg(bottom)}▄{RESET}")
            elif top == bottom:
                line.append(f"{_fg(top)}█{RESET}")
            else:
                line.append(f"{_fg(top)}{_bg(bottom)}▀{RESET}")
        rows.append("".join(line).rstrip())
    return rows


_RAMP = " .:-=+*#%@"


def ascii_rows(grid: Grid) -> list[str]:
    """Plain ASCII for terminals without colour: brightness picks the character, so the pupil stays dark."""
    rows = []
    for py in range(0, len(grid), 2):
        line = []
        for top, bottom in zip(grid[py], grid[py + 1], strict=True):
            colors = [c for c in (top, bottom) if c is not None]
            if not colors:
                line.append(" ")
                continue
            light = sum(0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2] for c in colors) / (255 * len(colors))
            line.append(_RAMP[min(len(_RAMP) - 1, round(light * (len(_RAMP) - 1)))])
        rows.append("".join(line).rstrip())
    return rows


def _logo_glyphs() -> list[str]:
    rows = [""] * 6
    for ch in "ACTAUDIT":
        glyph = LETTERS[ch]
        width = max(len(r) for r in glyph)
        for i in range(6):
            rows[i] += glyph[i].ljust(width) + " "
    return [r.rstrip() for r in rows]


_PLAIN = str.maketrans({"█": "#", "═": " ", "║": " ", "╗": " ", "╔": " ", "╝": " ", "╚": " ", "·": "-"})


def logo_rows(color: bool, unicode: bool = True) -> list[str]:
    glyphs = _logo_glyphs()
    if not color:
        return glyphs if unicode else [row.translate(_PLAIN).rstrip() for row in glyphs]
    span = max(len(r) for r in glyphs) + 8
    out = []
    for r, row in enumerate(glyphs):
        line = []
        for c, ch in enumerate(row):
            if ch == " ":
                line.append(" ")
                continue
            tint = gradient((c + r * 1.6) / span)
            line.append(_fg(tint if ch == "█" else shade(tint, 0.45)) + ch)  # darker box lines: a 3D edge
        out.append("".join(line) + RESET)
    return out


def _gradient_text(text: str) -> str:
    n = max(len(text) - 1, 1)
    return "".join(f"{_fg(gradient(i / n))}{ch}" for i, ch in enumerate(text)) + RESET


def fit_scale(columns: int, lines: int) -> float:
    """The biggest eye that fits beside the name in this terminal; the eye is the point."""
    return max(0.6, min(1.8, (columns - 4) / 90, (lines - 12) / 23))


def render(eye: Eye, *, color: bool, unicode: bool = True, openness: float = 1.0, gaze: float = 0.0) -> list[str]:
    """The whole banner: eye, name and tagline, as lines. Without colour, `unicode=False` keeps it pure ASCII."""
    color = color and unicode  # the colour version is drawn with block characters
    grid = eye.grid(openness, gaze)
    eye_lines = ansi_rows(grid) if color else ascii_rows(grid)
    logo = logo_rows(color, unicode)
    logo_width = max(len(r) for r in _logo_glyphs())
    lines = ["  " + row for row in eye_lines]
    lines.append("")
    pad = " " * (2 + max(0, (eye.width - logo_width) // 2))
    lines += [pad + row for row in logo]
    tag_pad = " " * (2 + max(0, (eye.width - len(TAGLINE)) // 2))
    tagline = TAGLINE if unicode else TAGLINE.translate(_PLAIN)
    lines.append(tag_pad + (_gradient_text(tagline) if color else tagline))
    return lines


def _can_print(stream: TextIO, text: str) -> bool:
    try:
        text.encode(getattr(stream, "encoding", None) or "ascii")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


# Open, look left, look right, back, blink: (openness, gaze, seconds to hold)
FRAMES = (
    [(o, 0.0, 0.045) for o in (0.0, 0.08, 0.2, 0.38, 0.6, 0.82, 0.96, 1.0)] + [(1.0, 0.0, 0.6)]
    + [(1.0, -g, 0.03) for g in (2, 4, 6, 7)] + [(1.0, -7.5, 0.55)]
    + [(1.0, g, 0.03) for g in (-5, -2, 1, 4, 6, 7)] + [(1.0, 7.5, 0.55)]
    + [(1.0, g, 0.03) for g in (5, 3, 1)] + [(1.0, 0.0, 0.3)]
    + [(o, 0.0, 0.03) for o in (0.6, 0.15, 0.6)] + [(1.0, 0.0, 0.0)]
)


def show(stream: TextIO, *, color: bool, animate: bool, scale: float | None = None,
         sleep: Callable[[float], None] = time.sleep) -> None:
    unicode = _can_print(stream, "█▀▄═║╗╔╝╚·")
    color = color and unicode
    if scale is None:
        size = shutil.get_terminal_size((96, 40))
        scale = fit_scale(size.columns, size.lines) if color else 0.84  # plain: fits 80 columns
    eye = Eye(scale)
    stream.write("\n")
    if not (color and animate):
        stream.write("\n".join(render(eye, color=color, unicode=unicode)) + "\n\n")
        return
    eye_height = eye.height // 2
    stream.write("\x1b[?25l")  # hide the cursor while the eye moves
    try:
        for i, (openness, gaze, hold) in enumerate(FRAMES):
            lines = render(eye, color=True, openness=openness, gaze=gaze)[:eye_height]
            if i:
                stream.write(f"\x1b[{eye_height}F")
            stream.write("".join(line + "\x1b[K\n" for line in lines))
            stream.flush()
            sleep(hold)
        for line in render(eye, color=True)[eye_height:]:
            stream.write(line + "\n")
            stream.flush()
            sleep(0.05)
        stream.write("\n")
    finally:
        stream.write("\x1b[?25h")
        stream.flush()


# ── SVG (README) ─────────────────────────────────────────────────────────────────────────────────

def _hex(c: Color) -> str:
    return f"#{c[0]:02x}{c[1]:02x}{c[2]:02x}"


def _rects(grid: Grid, x0: float, y0: float, size: float) -> list[str]:
    """One rect per run of same-coloured pixels in a row."""
    out = []
    for py, row in enumerate(grid):
        px = 0
        while px < len(row):
            color = row[px]
            run = 1
            while px + run < len(row) and row[px + run] == color:
                run += 1
            if color is not None:
                out.append(f'<rect x="{x0 + px * size:g}" y="{y0 + py * size:g}" width="{run * size:g}" '
                           f'height="{size:g}" fill="{_hex(color)}"/>')
            px += run
    return out


# Double box-drawing lines inside an 8x16 cell: (x1, y1, x2, y2) segments.
_A, _B = 2.5, 5.5  # x of the two vertical strokes
_H, _L = 6.0, 10.0  # y of the two horizontal strokes
_BOX = {
    "═": [(0, _H, 8, _H), (0, _L, 8, _L)],
    "║": [(_A, 0, _A, 16), (_B, 0, _B, 16)],
    "╗": [(0, _H, _B, _H), (_B, _H, _B, 16), (0, _L, _A, _L), (_A, _L, _A, 16)],
    "╔": [(_A, _H, 8, _H), (_A, _H, _A, 16), (_B, _L, 8, _L), (_B, _L, _B, 16)],
    "╝": [(0, _L, _B, _L), (_B, 0, _B, _L), (0, _H, _A, _H), (_A, 0, _A, _H)],
    "╚": [(_A, 0, _A, _L), (_A, _L, 8, _L), (_B, 0, _B, _H), (_B, _H, 8, _H)],
}


def render_svg() -> str:
    """The banner as an animated SVG: the iris looks around and the eye blinks (still with reduced motion)."""
    eye = Eye(1.0)
    p = 8  # SVG units per pixel; a terminal cell is p wide and 2p tall
    margin, bar = 24, 30
    width = eye.width * p + 2 * margin
    eye_top = bar + 12
    glyphs = _logo_glyphs()
    logo_width = max(len(r) for r in glyphs)
    logo_top = eye_top + eye.height * p + 14
    logo_left = (width - logo_width * p) / 2
    tag_y = logo_top + 6 * 2 * p + 30
    height = tag_y + 26
    cx, cy = margin + eye.cx * p, eye_top + eye.cy * p
    stops = "".join(f'<stop offset="{i / (len(BRAND) - 1):g}" stop-color="{_hex(c)}"/>' for i, c in enumerate(BRAND))
    dim = "".join(f'<stop offset="{i / (len(BRAND) - 1):g}" stop-color="{_hex(shade(c, 0.45))}"/>'
                  for i, c in enumerate(BRAND))

    # the almond opening, for clipping the iris and the lid shadow
    points = []
    for i in range(81):
        x = -eye.half_width + i * eye.half_width / 40
        points.append((x, eye.lids(x, 1.0)[0]))
    for i in range(80, -1, -1):
        x = -eye.half_width + i * eye.half_width / 40
        points.append((x, eye.lids(x, 1.0)[1]))
    almond = " ".join(f"{cx + x * p:.1f},{cy + y * p:.1f}" for x, y in points)

    logo = []
    for r, row in enumerate(glyphs):
        y = logo_top + r * 2 * p
        c = 0
        while c < len(row):
            if row[c] == "█":
                run = 1
                while c + run < len(row) and row[c + run] == "█":
                    run += 1
                logo.append(f'<rect x="{logo_left + c * p:g}" y="{y:g}" width="{run * p:g}" height="{2 * p:g}"/>')
                c += run
                continue
            for x1, y1, x2, y2 in _BOX.get(row[c], ()):
                x = logo_left + c * p
                logo.append(f'<path d="M{x + x1:g} {y + y1:g}L{x + x2:g} {y + y2:g}"/>')
            c += 1

    look = 7 * p  # how far the iris travels
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:g} {height:g}" width="{width:g}" '
        f'height="{height:g}" role="img" aria-labelledby="title">',
        "<title id=\"title\">actaudit: a giant watching eye above the name. Static security auditor for GitHub "
        "Actions.</title>",
        "<style>"
        "@keyframes look{0%,16%{transform:translateX(0)}22%,38%{transform:translateX(-" + f"{look}" + "px)}"
        "46%,62%{transform:translateX(" + f"{look}" + "px)}70%,100%{transform:translateX(0)}}"
        "@keyframes blink{0%,86%,92%,100%{transform:scaleY(1)}89%{transform:scaleY(.08)}}"
        f".iris{{animation:look 9s ease-in-out infinite}}"
        f".eye{{transform-box:view-box;transform-origin:{cx:g}px {cy:g}px;animation:blink 9s infinite}}"
        "@media (prefers-reduced-motion:reduce){.iris,.eye{animation:none}}"
        "</style>",
        "<defs>",
        f'<linearGradient id="brand" gradientUnits="userSpaceOnUse" x1="{logo_left:g}" x2="{width - logo_left:g}" '
        f'y1="0" y2="0">{stops}</linearGradient>',
        f'<linearGradient id="brand-dim" gradientUnits="userSpaceOnUse" x1="{logo_left:g}" '
        f'x2="{width - logo_left:g}" y1="0" y2="0">{dim}</linearGradient>',
        f'<clipPath id="opening"><polygon points="{almond}"/></clipPath>',
        '<linearGradient id="lid" x1="0" x2="0" y1="0" y2="1">'
        '<stop offset="0" stop-color="#000" stop-opacity=".58"/><stop offset=".32" stop-color="#000" '
        'stop-opacity="0"/><stop offset=".8" stop-color="#000" stop-opacity="0"/>'
        '<stop offset="1" stop-color="#000" stop-opacity=".3"/></linearGradient>',
        "</defs>",
        f'<rect width="{width:g}" height="{height:g}" rx="14" fill="#0d1117"/>',
        '<circle cx="22" cy="17" r="5" fill="#ff5f57"/><circle cx="40" cy="17" r="5" fill="#febc2e"/>'
        '<circle cx="58" cy="17" r="5" fill="#28c840"/>',
        '<g class="eye" shape-rendering="crispEdges">',
        *_rects(eye.grid(with_iris=False, lid_shadow=False), margin, eye_top, p),
        '<g clip-path="url(#opening)">',
        '<g class="iris">', *_rects(eye.iris_grid(), margin, eye_top, p), "</g>",
        f'<rect x="{margin + (eye.cx - eye.half_width) * p:g}" y="{cy - eye.upper * p:g}" '
        f'width="{eye.half_width * 2 * p:g}" height="{(eye.upper + eye.lower) * p:g}" fill="url(#lid)"/>',
        "</g></g>",
        '<g fill="url(#brand)" shape-rendering="crispEdges">', *[e for e in logo if e.startswith("<rect")], "</g>",
        '<g stroke="url(#brand-dim)" stroke-width="1.3" fill="none">', *[e for e in logo if e.startswith("<path")],
        "</g>",
        f'<text x="{width / 2:g}" y="{tag_y:g}" text-anchor="middle" fill="url(#brand)" '
        'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="15">'
        f"{TAGLINE}</text>",
        "</svg>",
    ]
    return "\n".join(parts) + "\n"


def write_svg(path: str) -> None:
    if path == "-":
        sys.stdout.write(render_svg())
    else:
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(render_svg())
