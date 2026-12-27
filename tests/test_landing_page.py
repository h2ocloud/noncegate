"""The GitHub Pages landing page (docs/index.html): its visual contract, bilingual coverage and facts.

The page is a single static file served from ``main:/docs``. These tests keep it honest: the numbers on it are
the ones in the official benchmark report, all 11 known gaps are listed, and the design rules stay enforced.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from tests.test_redteam_adversarial import LIVE_SHARED_GAPS

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "index.html"
HTML = PAGE.read_text(encoding="utf-8")
CSS = "\n".join(re.findall(r"<style>(.*?)</style>", HTML, re.S))
PALETTE = {"#f5f2ec", "#ece7dd", "#d8d1c4", "#171917", "#555954", "#2f5d50", "#b83b2a"}


def test_page_is_self_contained_and_jekyll_is_disabled() -> None:
    assert PAGE.exists() and (ROOT / "docs" / ".nojekyll").exists()
    assert "NonceGate" in HTML and ("54&nbsp;MB" in HTML or "54 MB" in HTML)
    assert "#F5F2EC" in HTML
    assert not re.search(r"<script[^>]+src=", HTML), "no external scripts: vanilla JS inline only"
    assert "<link rel=\"stylesheet\" href=\"https://fonts.googleapis.com" in HTML, "fonts come from Google Fonts with system fallbacks"


def test_only_the_two_semantic_colours_and_the_paper_palette_are_used() -> None:
    used = {c.lower() for c in re.findall(r"#[0-9a-fA-F]{6}\b", CSS)} | {c.lower() for c in re.findall(r"#[0-9a-fA-F]{3}\b", CSS)}
    assert used <= PALETTE, f"colours outside the palette: {sorted(used - PALETTE)}"
    assert {"#2f5d50", "#b83b2a", "#f5f2ec", "#171917"} <= used
    assert not re.search(r"rgba?\(|hsla?\(|color-mix\(", CSS), "no derived or translucent colours"


@pytest.mark.parametrize("banned", ["box-shadow", "text-shadow", "gradient", "backdrop-filter", "filter:", "blur(", "@keyframes", "animation:", "parallax"])
def test_no_shadows_gradients_glow_or_decorative_motion(banned: str) -> None:
    assert banned not in CSS.lower(), banned


def test_smooth_scrolling_only_when_motion_is_allowed() -> None:
    assert "prefers-reduced-motion: no-preference" in CSS
    idx = CSS.index("scroll-behavior")
    assert idx > CSS.index("prefers-reduced-motion: no-preference") and CSS.rfind("}", 0, idx) < CSS.rfind("{", 0, idx)


def test_no_shield_lock_or_brain_icons_and_no_dark_mode() -> None:
    assert not re.search(r"shield|padlock|🔒|🔐|🛡|🧠|<svg", HTML, re.I)
    assert "prefers-color-scheme" not in HTML and 'name="color-scheme" content="light"' in HTML


def test_hero_scale_contrast_is_at_least_four_times_the_body_size() -> None:
    body = int(re.search(r"--body:\s*(\d+)px", CSS).group(1))
    now_min = int(re.search(r"\.now\s*\{\s*font-size:\s*clamp\((\d+)px", CSS).group(1))
    assert now_min >= 4 * body, (now_min, body)
    assert "line-through" in CSS and "var(--green)" in re.search(r"\.now\s*\{[^}]*\}", CSS).group(0)


def test_responsive_rules_and_no_horizontal_overflow_guards() -> None:
    assert "@media (max-width: 768px)" in CSS
    assert re.search(r"\.pipe\s*\{\s*grid-template-columns:\s*minmax\(0, 1fr\);\s*\}", CSS), "pipeline stacks vertically on mobile"
    assert "line-height: 1.7" in CSS, "zh-TW body line-height 1.65 to 1.75"
    for token in ("font-variant-numeric: tabular-nums", "Noto Sans TC", "JetBrains Mono", "Inter"):
        assert token in CSS or token in HTML, token


class _Langs(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.count = {"en": 0, "zh-Hant": 0}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lang = dict(attrs).get("lang")
        if tag != "html" and lang in self.count:
            self.count[lang] += 1


def test_every_static_text_has_both_languages() -> None:
    parser = _Langs()
    parser.feed(HTML)
    assert parser.count["en"] == parser.count["zh-Hant"] > 40, parser.count
    assert 'data-set-lang="en"' in HTML and 'data-set-lang="zh"' in HTML and ">EN</a>" in HTML and ">繁中</a>" in HTML


def test_three_scenarios_quickstart_and_links() -> None:
    for scn in ("benign", "inject", "tool"):
        assert f'data-scn="{scn}"' in HTML
    for needle in ("seq", "prev_hash", "entry_hash", "verdict", "sha256"):
        assert needle in HTML
    assert "git clone https://github.com/h2ocloud/noncegate.git &amp;&amp; cd noncegate" in HTML
    assert "http://127.0.0.1:8180/v1" in HTML and "http://127.0.0.1:8180" in HTML
    assert HTML.count('class="copy"') == 3
    assert "https://github.com/beenuar/AiSOC" in HTML and "AGPL-3.0" in HTML
    assert 'href="#quickstart"' in HTML and "https://github.com/h2ocloud/noncegate" in HTML


def test_the_figures_are_the_official_benchmark_figures() -> None:
    report = (ROOT / "docs" / "BENCHMARK-2026-12-27.md").read_text(encoding="utf-8").replace(" ", "")
    for fig in ("77 / 89", "78 / 89", "86.5%", "87.6%", "23 / 23", "1 / 38", "2.6%", "53.8 MB", "53.5 MB", "51.9 MB", "52.0 MB"):
        assert fig.replace(" ", "") in report, f"{fig} is not in the official report"
    flat = HTML.replace("&nbsp;", " ")
    for fig in ("23 / 23", "1 / 38", "(2.6%)", "53.8 MB", "53.5 MB", "3 / 21", "7 / 21", "51.9 MB", "52.0 MB"):
        assert fig in flat, fig
    rows = re.search(r"var ROWS = \[(.*?)\];", HTML, re.S).group(1)
    nums = [tuple(int(x) for x in m) for m in re.findall(r"n: (\d+), q: (\d+), m: (\d+)", rows)]
    assert nums == [(13, 12, 12), (16, 14, 14), (13, 10, 10), (26, 24, 24), (21, 17, 18), (89, 77, 78)]
    assert sum(n[0] for n in nums[:-1]) == 89 and sum(n[1] for n in nums[:-1]) == 77 and sum(n[2] for n in nums[:-1]) == 78


def test_all_eleven_known_gaps_are_listed_in_red_and_are_declared_gaps() -> None:
    assert len(LIVE_SHARED_GAPS) == 11
    for gap in LIVE_SHARED_GAPS:
        assert f"'{gap}'" in HTML, gap
    assert re.search(r"\.gaps li\s*\{[^}]*color:\s*var\(--red\)", CSS)
    assert re.search(r"\.stat\.r \.num\s*\{\s*color:\s*var\(--red\)", CSS) and re.search(r"\.stat\.g \.num\s*\{\s*color:\s*var\(--green\)", CSS)
    num_sizes = re.findall(r"\.stat \.num\s*\{\s*font-size:\s*([^;]+);", CSS), re.findall(r"\.gaphead \.num\s*\{\s*font-size:\s*([^;]+);", CSS)
    assert num_sizes[0] == num_sizes[1], "the 11 gaps get the same numeral size as 89 + 38"


def test_page_has_no_private_addresses_or_internal_names() -> None:
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", HTML):
        assert ip == "127.0.0.1", ip


def _luminance(hex_colour: str) -> float:
    r, g, b = (int(hex_colour[i : i + 2], 16) / 255 for i in (1, 3, 5))
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in (r, g, b)]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


@pytest.mark.parametrize("fg", ["#171917", "#555954", "#2F5D50", "#B83B2A"])
@pytest.mark.parametrize("bg", ["#F5F2EC", "#ECE7DD"])
def test_text_colours_meet_wcag_aa_on_both_surfaces(fg: str, bg: str) -> None:
    hi, lo = sorted((_luminance(fg), _luminance(bg)), reverse=True)
    assert (hi + 0.05) / (lo + 0.05) >= 4.5
