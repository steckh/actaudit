from __future__ import annotations

import io
import xml.etree.ElementTree as ET

from actaudit import cli
from actaudit.banner import ART, Eye, ascii_rows, render, render_svg, resample, show

from .conftest import REPO_ROOT


def _utf8() -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(), encoding="utf-8")


def _text(stream: io.TextIOWrapper) -> str:
    stream.flush()
    return stream.buffer.getvalue().decode("utf-8")


def test_eye_geometry():
    eye = Eye(1.0)
    assert (eye.width, eye.height) == (144, 44)
    grid = eye.grid()
    assert grid == resample(ART, 144, 44) == ART  # at full size the art is drawn as it is
    assert grid[round(eye.cy)][round(eye.cx)] is None  # the slit pupil is open
    assert sum(c is not None for row in grid for c in row) > 1500
    assert Eye(1.37).height % 2 == 0  # two pixels per terminal row at any size


def test_blink_closes_to_a_lid_line():
    eye = Eye(1.0)
    closed = eye.grid(openness=0.0)
    middle = [row[round(eye.cx)] for row in closed]
    assert [y for y, c in enumerate(middle) if c is not None] == [23, 24]  # one line, two pixels thick
    half = eye.grid(openness=0.5)
    lit = [y for y, row in enumerate(half) if row[round(eye.cx) - 12] is not None]
    assert lit and min(lit) > 8 and max(lit) < 36  # squeezed towards the centre


def test_glitch_tears_rows_and_sweep_lights_them():
    eye = Eye(1.0)
    still = eye.grid()
    torn = eye.grid(glitch=1)
    changed = [y for y in range(eye.height) if torn[y] != still[y]]
    assert 1 <= len(changed) <= 18 and eye.grid(glitch=1) == torn  # repeatable
    lit = eye.grid(sweep=0.5)
    pairs = [(a, b) for ra, rb in zip(still, lit, strict=True) for a, b in zip(ra, rb, strict=True)]
    assert all((a is None) == (b is None) for a, b in pairs)
    assert any(a is not None and sum(b) > sum(a) for a, b in pairs)


def test_plain_ascii_banner_when_the_output_cannot_take_unicode():
    stream = io.StringIO()  # no encoding: treated as ASCII
    show(stream, color=False, animate=True)
    text = stream.getvalue()
    assert text.isascii() and "#" in text and "\x1b" not in text
    assert "static security auditor for GitHub Actions" in text
    assert max(len(line) for line in text.splitlines()) <= 80  # fits a standard terminal


def test_colour_banner_animates_and_restores_the_cursor():
    stream = _utf8()
    pauses = []
    show(stream, color=True, animate=True, scale=0.7, sleep=pauses.append)
    text = _text(stream)
    assert text.count("\x1b[") > 1000 and "▀" in text
    assert text.index("\x1b[?25l") < text.rindex("\x1b[?25h")  # cursor hidden, then shown again
    assert len(pauses) > 20


def test_still_colour_banner_has_the_name():
    stream = _utf8()
    show(stream, color=True, animate=False, scale=0.7)
    text = _text(stream)
    assert "\x1b[?25l" not in text  # nothing to hide when nothing moves
    assert "╗" in text and "static security auditor" not in text  # the tagline is painted letter by letter


def test_ascii_eye_keeps_the_pupil_dark():
    eye = Eye(1.0)
    rows = ascii_rows(eye.grid())
    assert rows[round(eye.cy) // 2][round(eye.cx)] == " "
    plain = ascii_rows(Eye(2.0).grid(), 2)
    assert plain[round(eye.cy) // 2][round(eye.cx)] == " " and len(set("".join(plain)) - {" "}) >= 5  # shading


def test_render_lines_fit_the_eye():
    eye = Eye(1.0)
    lines = render(eye, color=False, unicode=False)
    assert len(lines) == eye.height // 2 + 1 + 6 + 1


def test_svg_is_valid_animated_and_accessible():
    svg = render_svg()
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "actaudit" in root.find("{http://www.w3.org/2000/svg}title").text
    assert "prefers-reduced-motion" in svg and "@keyframes blink" in svg and "@keyframes t0" in svg
    assert "<script" not in svg  # GitHub strips scripts; the animation is CSS only


def test_readme_banner_is_up_to_date():
    committed = (REPO_ROOT / "docs" / "assets" / "banner.svg").read_text(encoding="utf-8")
    assert committed == render_svg(), "regenerate with: actaudit banner --svg docs/assets/banner.svg"


def test_banner_command(tmp_path, capsys):
    assert cli.main(["banner", "--still", "--no-color"]) == 0
    assert "#" in capsys.readouterr().out
    out = tmp_path / "b.svg"
    assert cli.main(["banner", "--svg", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == render_svg()
