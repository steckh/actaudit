"""The actaudit banner: a giant watching eye over the name.

`actaudit banner` draws it in the terminal: the pixel-art eye of the actaudit banner image (eye_art.py) in 24-bit
colour, two pixels per character cell with "▀" (foreground = upper pixel, background = lower). On an interactive
terminal it opens, a light sweeps across it, it glitches and it blinks; without colour it is plain ASCII.
`actaudit banner --svg FILE` writes the animated vector version used in the README.
"""

from __future__ import annotations

import math
import random
import shutil
import sys
import time
from collections.abc import Callable
from typing import TextIO

from . import __version__
from .eye_art import PALETTE, ROWS

Color = tuple[int, int, int]
Grid = list[list["Color | None"]]

BRAND = ((0, 255, 200), (40, 160, 255), (150, 90, 255), (255, 60, 170))  # cyan -> blue -> violet -> pink
CYAN: Color = (0, 255, 220)
PINK: Color = (255, 60, 170)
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


_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _decode() -> Grid:
    palette = [(int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)) for h in PALETTE]
    return [[None if ch == " " else palette[_ALPHABET.index(ch)] for ch in row] for row in ROWS]


ART: Grid = _decode()
ART_WIDTH, ART_HEIGHT = len(ART[0]), len(ART)
_CX, _CY, _HALF = 73.5, 24.0, 60.0  # the pupil's centre and the almond's half width, in art pixels


def resample(grid: Grid, width: int, height: int) -> Grid:
    """Scale pixel art: each new pixel is the mean of the brighter half of the coloured pixels it covers, or
    transparent when fewer than 40% of them are coloured (so the dark seams and the pupil stay open)."""
    sh, sw = len(grid), len(grid[0])
    out: Grid = []
    for y in range(height):
        y0 = int(y * sh / height)
        y1 = max(y0 + 1, math.ceil((y + 1) * sh / height - 1e-9))
        row: list[Color | None] = []
        for x in range(width):
            x0 = int(x * sw / width)
            x1 = max(x0 + 1, math.ceil((x + 1) * sw / width - 1e-9))
            box = [grid[j][i] for j in range(y0, min(y1, sh)) for i in range(x0, min(x1, sw))]
            lit = sorted((c for c in box if c is not None), key=sum)
            if not lit or len(lit) < 0.4 * len(box):
                row.append(None)
                continue
            lit = lit[len(lit) // 2:]
            row.append((round(sum(c[0] for c in lit) / len(lit)), round(sum(c[1] for c in lit) / len(lit)),
                        round(sum(c[2] for c in lit) / len(lit))))
        out.append(row)
    return out


class Eye:
    """The neon eye of the actaudit banner, with a slit pupil and glitch streaks. `scale` 1 is 144x44 pixels."""

    def __init__(self, scale: float = 1.0):
        self.s = scale
        self.width = max(8, round(ART_WIDTH * scale))
        self.height = max(2, round(ART_HEIGHT * scale) // 2 * 2)  # even: two pixels per terminal row
        sx, self.sy = self.width / ART_WIDTH, self.height / ART_HEIGHT
        self.cx, self.cy, self.half = _CX * sx, _CY * self.sy, _HALF * sx
        self.pixels = resample(ART, self.width, self.height)

    def _pixel(self, py: int, px: int) -> Color | None:
        return self.pixels[py][px] if 0 <= py < self.height and 0 <= px < self.width else None

    def lid(self, px: float) -> Color:
        """The closed lid: a line in the brand gradient across the almond."""
        return gradient((px - self.cx + self.half) / (2 * self.half))

    def tears(self, seed: int) -> dict[int, int]:
        """A glitch: a few bands of rows torn sideways, as {row: shift in pixels}."""
        rng = random.Random(seed)
        torn: dict[int, int] = {}
        for _ in range(rng.randint(1, 3)):
            top = rng.randrange(self.height)
            shift = rng.choice((-1, 1)) * max(1, round(rng.randint(3, 10) * self.s))
            for py in range(top, min(self.height, top + rng.randint(1, 3) * max(1, round(2 * self.sy)))):
                torn[py] = shift
        return torn

    def grid(self, openness: float = 1.0, glitch: int | None = None, sweep: float | None = None) -> Grid:
        """The eye, `openness` 0 (shut) to 1; torn by glitch number `glitch`; lit by a band of light at `sweep`
        (0 is the left edge, 1 the right)."""
        torn = self.tears(glitch) if glitch is not None else {}
        line = max(1.0, self.sy)  # half the lid line's thickness
        out: Grid = []
        for py in range(self.height):
            y = py + 0.5 - self.cy
            shift = torn.get(py, 0)
            row: list[Color | None] = []
            for px in range(self.width):
                # blink: inside the almond, rows are squeezed towards the centre line
                w = max(0.0, 1 - ((px + 0.5 - self.cx) / self.half) ** 2) ** 0.5
                o = 1 - (1 - openness) * w
                if o < 0.08:
                    color = self.lid(px) if abs(y) < line else None
                else:
                    color = self._pixel(math.floor(self.cy + y / o), px - shift)
                if color is not None and shift:
                    color = mix(color, CYAN if shift < 0 else PINK, 0.45)
                if color is not None and sweep is not None:
                    color = shade(color, 1 + 0.45 * math.exp(-((px - sweep * self.width) / (10 * self.s)) ** 2))
                row.append(color)
            out.append(row)
        return out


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


def ascii_rows(grid: Grid, k: int = 1) -> list[str]:
    """Plain ASCII for terminals without colour. Each character covers k x 2k pixels; how much of it is lit, and how
    brightly, picks the character, so solid parts read as `@` and the pupil and the seams stay open."""
    rows = []
    for py in range(0, len(grid) - 2 * k + 1, 2 * k):
        line = []
        for px in range(0, len(grid[0]) - k + 1, k):
            box = [grid[y][x] for y in range(py, py + 2 * k) for x in range(px, px + k)]
            lit = [c for c in box if c is not None]
            if len(lit) * 4 < len(box):
                line.append(" ")
                continue
            light = sum(0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2] for c in lit) / (255 * len(lit))
            value = min(1.0, (len(lit) / len(box)) ** 0.7 * (0.35 + light * 1.4))
            line.append(_RAMP[max(1, round(value * (len(_RAMP) - 1)))])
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
    """The biggest eye that fits in this terminal, with the name below it; the eye is the point."""
    return max(0.4, min(1.5, (columns - 4) / ART_WIDTH, (lines - 11) / (ART_HEIGHT / 2)))


PLAIN_SCALE = 0.53  # the plain ASCII eye is 76 columns wide: it fits a standard terminal


def render(eye: Eye, *, color: bool, unicode: bool = True, openness: float = 1.0, glitch: int | None = None,
           sweep: float | None = None) -> list[str]:
    """The whole banner: eye, name and tagline, as lines. Without colour, `unicode=False` keeps it pure ASCII."""
    color = color and unicode  # the colour version is drawn with block characters
    if color:
        eye_lines = ansi_rows(eye.grid(openness, glitch, sweep))
    else:  # sampled twice as finely, so each character can show how much of it is lit
        eye_lines = ascii_rows(Eye(eye.s * 2).grid(openness, glitch, sweep), 2)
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


# It opens, a light sweeps across it, it glitches, and it blinks: (openness, sweep, glitch, seconds to hold)
FRAMES = (
    [(o, None, None, 0.045) for o in (0.0, 0.1, 0.25, 0.45, 0.7, 0.9, 1.0)] + [(1.0, None, None, 0.35)]
    + [(1.0, -0.1 + 1.2 * i / 15, None, 0.03) for i in range(16)] + [(1.0, None, None, 0.3)]
    + [(1.0, None, 1, 0.07), (1.0, None, None, 0.05), (1.0, None, 2, 0.05), (1.0, None, 3, 0.06)]
    + [(1.0, None, None, 0.35)]
    + [(o, None, None, 0.035) for o in (0.55, 0.15, 0.0, 0.3, 0.7)] + [(1.0, None, None, 0.0)]
)


def show(stream: TextIO, *, color: bool, animate: bool, scale: float | None = None,
         sleep: Callable[[float], None] = time.sleep) -> None:
    unicode = _can_print(stream, "█▀▄═║╗╔╝╚·")
    color = color and unicode
    if scale is None:
        size = shutil.get_terminal_size((96, 40))
        scale = fit_scale(size.columns, size.lines) if color else PLAIN_SCALE
    eye = Eye(scale)
    stream.write("\n")
    if not (color and animate):
        stream.write("\n".join(render(eye, color=color, unicode=unicode)) + "\n\n")
        return
    eye_height = eye.height // 2
    stream.write("\x1b[?25l")  # hide the cursor while the eye moves
    try:
        for i, (openness, sweep, glitch, hold) in enumerate(FRAMES):
            lines = render(eye, color=True, openness=openness, glitch=glitch, sweep=sweep)[:eye_height]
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


_TEARS = ((1, 30), (3, 34))  # glitch number, and when it shows (percent of the loop)


def render_svg() -> str:
    """The banner as an animated SVG: the eye blinks and glitches now and then (still with reduced motion)."""
    eye = Eye(1.0)
    p, q = 5, 8  # SVG units per eye pixel; per logo cell (a terminal cell is q wide and 2q tall)
    margin, bar = 24, 30
    width = eye.width * p + 2 * margin
    eye_top = bar + 14
    glyphs = _logo_glyphs()
    logo_width = max(len(r) for r in glyphs)
    logo_top = eye_top + eye.height * p + 18
    logo_left = (width - logo_width * q) / 2
    tag_y = logo_top + 6 * 2 * q + 30
    height = tag_y + 26
    cy = eye_top + eye.cy * p
    stops = "".join(f'<stop offset="{i / (len(BRAND) - 1):g}" stop-color="{_hex(c)}"/>' for i, c in enumerate(BRAND))
    dim = "".join(f'<stop offset="{i / (len(BRAND) - 1):g}" stop-color="{_hex(shade(c, 0.45))}"/>'
                  for i, c in enumerate(BRAND))

    # the almond blinks; the glitch streaks beside it stay put
    still = eye.grid()
    inner = [abs(px + 0.5 - eye.cx) < eye.half * 0.8 for px in range(eye.width)]
    almond = [[c if inner[px] else None for px, c in enumerate(row)] for row in still]
    streaks = [[None if inner[px] else c for px, c in enumerate(row)] for row in still]

    tears, keyframes = [], []
    for n, (seed, at) in enumerate(_TEARS):
        torn = eye.tears(seed)
        grid = eye.grid(glitch=seed)
        band = [[c if py in torn else None for c in row] for py, row in enumerate(grid)]
        covers = "".join(f'<rect x="{margin:g}" y="{eye_top + py * p:g}" width="{eye.width * p:g}" height="{p:g}" '
                         'fill="#0d1117"/>' for py in sorted(torn))
        tears.append(f'<g class="tear t{n}">{covers}' + "".join(_rects(band, margin, eye_top, p)) + "</g>")
        keyframes.append(f"@keyframes t{n}{{0%,{at}%{{opacity:0}}{at + 0.1:g}%,{at + 1.2:g}%{{opacity:1}}"
                         f"{at + 1.3:g}%,100%{{opacity:0}}}}.t{n}{{animation:t{n} 8s linear infinite}}")

    logo = []
    for r, row in enumerate(glyphs):
        y = logo_top + r * 2 * q
        c = 0
        while c < len(row):
            if row[c] == "█":
                run = 1
                while c + run < len(row) and row[c + run] == "█":
                    run += 1
                logo.append(f'<rect x="{logo_left + c * q:g}" y="{y:g}" width="{run * q:g}" height="{2 * q:g}"/>')
                c += run
                continue
            for x1, y1, x2, y2 in _BOX.get(row[c], ()):
                x = logo_left + c * q
                logo.append(f'<path d="M{x + x1:g} {y + y1:g}L{x + x2:g} {y + y2:g}"/>')
            c += 1

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:g} {height:g}" width="{width:g}" '
        f'height="{height:g}" role="img" aria-labelledby="title">',
        "<title id=\"title\">actaudit: a giant neon pixel-art eye with a slit pupil, watching over the name. Static "
        "security auditor for GitHub Actions.</title>",
        "<style>"
        "@keyframes blink{0%,88%,94%,100%{transform:scaleY(1)}91%{transform:scaleY(.05)}}"
        f".lid{{transform-box:view-box;transform-origin:0 {cy:g}px;animation:blink 8s infinite}}"
        ".tear{opacity:0}" + "".join(keyframes) +
        "@media (prefers-reduced-motion:reduce){.lid,.tear{animation:none}}"
        "</style>",
        "<defs>",
        f'<linearGradient id="brand" gradientUnits="userSpaceOnUse" x1="{logo_left:g}" x2="{width - logo_left:g}" '
        f'y1="0" y2="0">{stops}</linearGradient>',
        f'<linearGradient id="brand-dim" gradientUnits="userSpaceOnUse" x1="{logo_left:g}" '
        f'x2="{width - logo_left:g}" y1="0" y2="0">{dim}</linearGradient>',
        "</defs>",
        f'<rect width="{width:g}" height="{height:g}" rx="14" fill="#0d1117"/>',
        '<circle cx="22" cy="17" r="5" fill="#ff5f57"/><circle cx="40" cy="17" r="5" fill="#febc2e"/>'
        '<circle cx="58" cy="17" r="5" fill="#28c840"/>',
        '<g shape-rendering="crispEdges">',
        *_rects(streaks, margin, eye_top, p),
        '<g class="lid">', *_rects(almond, margin, eye_top, p), "</g>",
        *tears,
        "</g>",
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
