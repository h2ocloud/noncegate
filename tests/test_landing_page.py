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


ASSETS = ROOT / "docs" / "assets"
SHOTS = {"ui-desktop-1280.png": (1280, 1080), "ui-mobile-390.png": (780, 1966)}  # the mobile shot is a 390 CSS px viewport at 2x


def _section(section_id: str) -> str:
    match = re.search(rf'<section id="{section_id}".*?</section>', HTML, re.S)
    assert match, section_id
    return match.group(0)


def _png_chunks(data: bytes) -> list[str]:
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    kinds, pos = [], 8
    while pos < len(data):
        length = int.from_bytes(data[pos : pos + 4], "big")
        kinds.append(data[pos + 4 : pos + 8].decode("ascii"))
        pos += 12 + length
    return kinds


@pytest.mark.parametrize("name", list(SHOTS))
def test_ui_screenshots_are_shipped_optimised_and_carry_no_metadata(name: str) -> None:
    data = (ASSETS / name).read_bytes()
    assert len(data) < 300_000, "an optimised flat-colour PNG, not a raw capture"
    width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    assert (width, height) == SHOTS[name]
    chunks = _png_chunks(data)
    assert chunks[0] == "IHDR" and chunks[-1] == "IEND"
    assert not {"tEXt", "iTXt", "zTXt", "eXIf", "tIME"} & set(chunks), "no embedded text, path or timestamp metadata"


def test_console_section_shows_both_screenshots_with_relative_paths_size_and_bilingual_alt() -> None:
    sec = _section("console")
    imgs = re.findall(r"<img\b[^>]*>", sec, re.S)
    assert len(imgs) == 2
    for img, (name, (w, h)) in zip(imgs, SHOTS.items(), strict=True):
        assert f'src="assets/{name}"' in img, "repo-relative path, no CDN"
        assert f'width="{w}"' in img and f'height="{h}"' in img, "intrinsic size keeps the layout from jumping"
        alt_en, alt_zh = re.search(r'data-alt-en="([^"]+)"', img), re.search(r'data-alt-zh="([^"]+)"', img)
        assert alt_en and alt_zh and len(alt_en.group(1)) > 40 and len(alt_zh.group(1)) > 20
        assert f'alt="{alt_en.group(1)}"' in img, "without script the alt text is the English one"
        assert re.search(r"[\u4e00-\u9fff]", alt_zh.group(1)) and not re.search(r"[\u4e00-\u9fff]", alt_en.group(1))
    assert "img[data-alt-en]" in HTML and "data-alt-zh" in HTML.split("function setLang", 1)[1].split("setLang(lang(), false)", 1)[0], "setLang swaps the alt text"
    assert '<figcaption' in sec and sec.count('lang="en"') == sec.count('lang="zh-Hant"')


def test_console_copy_names_the_local_read_only_hash_chain_and_replay_points() -> None:
    flat = re.sub(r"<[^>]+>", " ", _section("console"))
    for phrase in ("127.0.0.1", "read-only", "hash-chain", "replay", "Replay", "GET"):
        assert phrase in flat, phrase
    for phrase in ("唯讀", "雜湊鏈", "replay", "127.0.0.1"):
        assert phrase in flat, phrase


def test_screenshots_sit_side_by_side_on_desktop_and_stack_on_small_screens_inside_a_flat_hairline() -> None:
    assert re.search(r"\.shots\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*2\.6fr\)\s+minmax\(0,\s*1fr\)", CSS)
    stacked = re.search(r"@media \(max-width: 900px\)\s*\{(.*?)\n\}", CSS, re.S).group(1)
    assert re.search(r"\.shots\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)", stacked)
    img_rule = re.search(r"\.shot img\s*\{([^}]*)\}", CSS).group(1)
    assert "border: 1px solid var(--line)" in img_rule and "width: 100%" in img_rule and "height: auto" in img_rule
    assert "radius" not in img_rule and "shadow" not in img_rule


def test_watcher_section_keeps_the_core_offline_and_lists_the_alert_kinds() -> None:
    sec = _section("watcher")
    flat = re.sub(r"<[^>]+>", " ", sec)
    assert "scripts/telegram_watcher.py" in flat
    assert "never opens an outbound connection" in flat and "Never connects outward" in flat
    assert "從不對外連網" in flat and "從不對外連線" in flat
    for kind in ("blocked", "tool_blocked", "approval_required", "secret redaction", "機密遮罩"):
        assert kind in flat, kind
    assert "Never prompts, replies, tool arguments, model names or secrets" in flat
    assert "only piece that talks to Telegram" in flat
    assert not re.search(r"(?:proxy|core)[^.]{0,40}(?:sends|connects to) Telegram", flat, re.I), "the core is never said to reach Telegram"
    assert sec.count('lang="en"') == sec.count('lang="zh-Hant"')


def test_new_sections_add_no_external_dependency_script_or_inline_style_and_come_before_quickstart() -> None:
    both = _section("console") + _section("watcher")
    assert not re.search(r"\b(?:src|srcset)=\"(?:https?:)?//", both), "images and everything else come from this repository"
    assert " style=" not in both and "<script" not in both and "<link" not in both and "<iframe" not in both
    hrefs = re.findall(r'href="([^"]+)"', both)
    assert all(h.startswith(("assets/", "https://github.com/h2ocloud/noncegate")) for h in hrefs), hrefs
    assert HTML.index('id="console"') < HTML.index('id="watcher"') < HTML.index('id="quickstart"')
    assert 'class="copy"' not in both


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
