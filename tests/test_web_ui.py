"""``GET /ui``: the read-only report page. It must be served, read-only, self-contained and safe to render untrusted ledger text."""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from home_guardrail import webui

from .conftest import API_TOKEN, MCP_TOKEN, UPSTREAM_KEY, chat
from .test_proxy import INJECTED_PAGE, conversation_with_tool_result

ROOT = Path(__file__).resolve().parents[1]
UI_DIR = ROOT / "src" / "home_guardrail" / "ui"
ASSETS = {"/ui": "index.html", "/ui/app.css": "app.css", "/ui/app.js": "app.js"}
TEXT = {name: (UI_DIR / name).read_text(encoding="utf-8") for name in ASSETS.values()}
HTML, CSS, JS = TEXT["index.html"], TEXT["app.css"], TEXT["app.js"]
CSS_CODE = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)  # comments may talk about what the rules avoid
PALETTE = {"#f5f2ec", "#ece7dd", "#d8d1c4", "#171917", "#555954", "#2f5d50", "#b83b2a"}


# ---- served --------------------------------------------------------------------------------


def test_ui_is_served_with_html_css_and_js(client: TestClient) -> None:
    for path, name in ASSETS.items():
        r = client.get(path)
        assert r.status_code == 200, path
        assert r.content == (UI_DIR / name).read_bytes()
    assert client.get("/ui").headers["content-type"].startswith("text/html")
    assert client.get("/ui/app.css").headers["content-type"].startswith("text/css")
    assert client.get("/ui/app.js").headers["content-type"].startswith("text/javascript")
    assert "NonceGate" in client.get("/ui").text


def test_ui_needs_no_token_because_it_carries_no_data_but_the_api_behind_it_still_does(client: TestClient) -> None:
    assert client.get("/ui").status_code == 200
    for path in ("/v1/ledger", "/v1/ledger/verify", "/v1/approvals", "/v1/ledger/1/replay"):
        assert client.get(path).status_code == 401, path


def test_ui_serves_no_secret_not_even_the_configured_tokens(client: TestClient) -> None:
    served = "".join(client.get(p).text for p in ASSETS)
    for secret in (API_TOKEN, MCP_TOKEN, UPSTREAM_KEY):
        assert secret not in served


@pytest.mark.parametrize("path", list(ASSETS))
@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_ui_refuses_every_state_changing_method(client: TestClient, auth, path: str, method: str) -> None:
    r = getattr(client, method)(path, headers=auth)
    assert r.status_code == 405, (method, path)
    assert r.headers.get("allow", "").upper() == "GET"


def test_ui_requests_do_not_touch_the_ledger_or_the_model(client: TestClient, auth, upstream) -> None:
    before = client.get("/v1/ledger", headers=auth).json()["data"]
    for path in ASSETS:
        client.get(path)
        client.post(path, json={})
    assert client.get("/v1/ledger", headers=auth).json()["data"] == before
    assert upstream.state.requests == []


def test_other_paths_are_still_404(client: TestClient) -> None:
    for path in ("/ui/other.js", "/ui/app.js.map", "/ui/index.html", "/index.html"):
        assert client.get(path).status_code == 404, path


def test_a_damaged_install_loses_the_page_not_the_guardrail(monkeypatch: pytest.MonkeyPatch, make_client: Callable[..., TestClient]) -> None:
    class Missing:
        def joinpath(self, *_: str) -> Missing:
            return self

        def read_bytes(self) -> bytes:
            raise FileNotFoundError("gone")

    monkeypatch.setattr(webui.resources, "files", lambda _pkg: Missing())
    c = make_client()
    assert c.get("/ui").status_code == 404
    assert c.get("/healthz").status_code == 200


# ---- headers -------------------------------------------------------------------------------


@pytest.mark.parametrize("path", list(ASSETS))
def test_security_headers(client: TestClient, path: str) -> None:
    h = client.get(path).headers
    csp = h["content-security-policy"]
    for directive in ("default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"):
        assert directive in csp, directive
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "http" not in csp and "*" not in csp
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer"
    assert h["cache-control"] == "no-store"


# ---- self-contained: no CDN, no external fetch ----------------------------------------------


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def _html_tags() -> list[tuple[str, dict[str, str | None]]]:
    parser = _Tags()
    parser.feed(HTML)
    return parser.tags


@pytest.mark.parametrize("name", list(TEXT))
def test_no_external_urls_anywhere(name: str) -> None:
    text = TEXT[name]
    assert not re.search(r"https?://", text, re.I), "no http:// or https:// reference (CDN script, font, image, link)"
    assert not re.search(r"(?<![:\w])//[\w.-]+\.\w", text), "no protocol-relative URL"
    assert "@import" not in text and "url(" not in text


def test_only_same_origin_assets_and_no_inline_script_or_style() -> None:
    tags = _html_tags()
    scripts = [a for t, a in tags if t == "script"]
    assert [a.get("src") for a in scripts] == ["/ui/app.js"]
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", HTML), "no inline script"
    assert "<style" not in HTML.lower(), "no inline stylesheet"
    links = [a for t, a in tags if t == "link"]
    assert [(a.get("rel"), a.get("href")) for a in links] == [("stylesheet", "/ui/app.css")]
    for _, attrs in tags:
        assert not any(k.startswith("on") for k in attrs), "no inline event handler"
        assert "style" not in attrs, "no style attribute (blocked by the CSP and not needed)"
    assert not [t for t, _ in tags if t in {"iframe", "object", "embed", "img", "video", "audio", "base", "noscript"}]


def test_fonts_are_the_system_monospace_stack() -> None:
    assert "font-face" not in CSS and "fonts.googleapis" not in CSS + HTML
    assert "ui-monospace" in CSS and "monospace" in CSS
    assert "font-variant-numeric: tabular-nums" in CSS


# ---- read-only ------------------------------------------------------------------------------


def test_page_has_no_form_and_no_write_or_approval_controls() -> None:
    tags = _html_tags()
    assert not [t for t, _ in tags if t in {"form", "textarea"}], "nothing on the page submits anything"
    assert "form-action 'none'" in webui.CONTENT_SECURITY_POLICY
    buttons = " ".join(re.findall(r"<button[^>]*>(.*?)</button>", HTML, re.S)).lower()
    for word in ("approve", "deny", "decide", "reject", "delete", "remove", "submit", "send", "save"):
        assert word not in buttons, word
    visible = re.sub(r"<[^>]+>", " ", HTML).lower()
    assert "/decision" not in HTML + JS, "the approval-decision endpoint is never referenced"
    assert "approve" not in visible, "the page offers no approve/deny action and does not even mention one"


def test_script_only_ever_issues_get_requests() -> None:
    fetches = re.findall(r"\bfetch\s*\(", JS)
    assert len(fetches) == 1, "a single, central request function"
    assert re.search(r"method:\s*'GET'", JS)
    assert not re.search(r"method:\s*['\"](?!GET\b)", JS, re.I)
    for verb in ("POST", "PUT", "PATCH", "DELETE", "FormData", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "importScripts", "Worker("):
        assert verb not in JS, verb
    assert "body:" not in JS, "no request body"


def test_script_only_reads_the_known_read_only_endpoints() -> None:
    paths = set(re.findall(r"'(/v1/[^']*)'", JS))
    assert paths == {"/v1/ledger", "/v1/approvals", "/v1/ledger/verify", "/v1/ledger/"}, paths
    assert "/v1/chat" not in JS and "/v1/tools" not in JS and "/mcp" not in JS
    assert "window.location.origin" in JS, "requests stay on this origin"


def test_token_handling_is_memory_or_session_storage_only_and_never_in_a_url() -> None:
    assert 'type="password"' in HTML and 'autocomplete="off"' in HTML
    assert "localStorage" not in JS and "document.cookie" not in JS and "indexedDB" not in JS
    assert "sessionStorage" in JS and "credentials: 'omit'" in JS
    assert not re.search(r"searchParams\.set\(\s*['\"](?:token|authorization|api_key)", JS, re.I)
    assert not re.search(r"location\.(?:hash|search)", JS), "the token is never read from or written to the address bar"
    assert not re.search(r"[\"'](?:sk|hg|ghp|xox)[-_][A-Za-z0-9]{8,}", HTML + JS), "no literal token in the shipped files"


# ---- XSS: ledger text is untrusted ----------------------------------------------------------


def test_output_is_never_parsed_as_markup() -> None:
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment", "DOMParser", "srcdoc", "eval(", "new Function", "setTimeout('", 'setTimeout("', "javascript:"):
        assert banned not in JS, banned
    assert "setAttribute('style'" not in JS and 'setAttribute("style"' not in JS
    assert "textContent" in JS and "createTextNode" in JS


def test_every_attribute_key_comes_from_a_fixed_allowlist() -> None:
    assert re.search(r"const ATTRS = new Set\(\[[^\]]*\]\)", JS)
    allowed = set(re.findall(r"'([a-z-]+)'", re.search(r"const ATTRS = new Set\(\[([^\]]*)\]\)", JS).group(1)))
    assert not allowed & {"href", "src", "srcdoc", "style", "action", "formaction", "onclick", "onerror"}, allowed
    # the only setAttribute call is the one inside the element builder, guarded by that allowlist
    assert len(re.findall(r"\.setAttribute\(", JS)) == 1 and "ATTRS.has(key)" in JS


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_script_is_valid_javascript() -> None:
    r = subprocess.run(["node", "--check", str(UI_DIR / "app.js")], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


# ---- the page and the API agree on field names ----------------------------------------------


def test_the_fields_the_page_reads_exist_in_the_real_api_responses(client: TestClient, auth) -> None:
    chat(client, "hello")
    chat(client, conversation_with_tool_result(INJECTED_PAGE))
    chat(client, "creds", model="mock-secret")
    chat(client, "wipe", model="mock-tool-rm")
    chat(client, "push", model="mock-tool-approval")

    listing = client.get("/v1/ledger", headers=auth, params={"limit": 200, "since": "24h", "verdict": "", "rule": ""}).json()
    assert {"object", "data", "next_before_id"} <= listing.keys()
    row = listing["data"][0]
    for field in ("id", "ts", "kind", "model", "verdict", "latency_ms", "hit_kinds", "tool_decisions"):
        assert field in row, field
        assert field in JS, f"the page does not read {field}"
    verdicts = {e["verdict"] for e in listing["data"]}
    assert {"allowed", "blocked", "modified", "tool_blocked"} <= verdicts
    options = set(re.findall(r"<option>([a-z_]+)</option>", HTML))
    assert verdicts <= options, "every verdict the server produced is in the Decision filter"
    assert any(k.startswith("redact:") for e in listing["data"] for k in e["hit_kinds"]), "the redaction prefix the page looks for is the one the server writes"
    assert any(t["decision"] == "approval_required" for e in listing["data"] for t in e["tool_decisions"])

    chain = client.get("/v1/ledger/verify", headers=auth).json()
    assert {"ok", "checked", "first_bad_id", "reason"} <= chain.keys()
    pending = client.get("/v1/approvals", headers=auth, params={"status": "pending", "limit": 100}).json()
    assert pending["object"] == "list" and pending["data"]
    for field in ("id", "tool_name", "preview", "rules", "created_at", "expires_at", "event_id"):
        assert field in pending["data"][0], field
    replay = client.get(f"/v1/ledger/{row['id']}/replay", headers=auth).json()
    assert {"event", "steps"} <= replay.keys() and {"phase", "detail"} <= replay["steps"][0].keys()
    for field in ("hit_kinds", "tool_decisions", "next_before_id", "first_bad_id", "tool_name", "event_id", "steps", "reevaluation"):
        assert field in JS, field


def test_hostile_ledger_text_reaches_the_page_only_as_json_data(client: TestClient, auth) -> None:
    """Model names and prompts are client-controlled and land in the ledger; the API returns them as plain JSON strings."""
    hostile = "<img src=x onerror=alert(1)><script>alert(2)</script>"
    r = chat(client, hostile, model=hostile)
    assert r.status_code == 200
    row = client.get("/v1/ledger", headers=auth).json()["data"][0]
    assert row["model"] == hostile
    assert client.get("/v1/ledger", headers=auth).headers["content-type"].startswith("application/json")
    assert hostile not in client.get("/ui").text, "the page itself never embeds ledger text"


# ---- palette and flatness (same contract as the landing page) -------------------------------


def test_only_the_paper_palette_and_the_two_semantic_colours_are_used() -> None:
    used = {c.lower() for c in re.findall(r"#[0-9a-fA-F]{6}\b", CSS_CODE)}
    assert used <= PALETTE, sorted(used - PALETTE)
    assert {"#f5f2ec", "#ece7dd", "#d8d1c4", "#2f5d50", "#b83b2a"} <= used
    assert not re.search(r"rgba?\(|hsla?\(|color-mix\(", CSS_CODE)
    assert not re.findall(r"#[0-9a-fA-F]{3}\b", CSS_CODE)


@pytest.mark.parametrize("banned", ["box-shadow", "text-shadow", "gradient", "backdrop-filter", "filter:", "blur(", "@keyframes", "animation:", "transition", "prefers-color-scheme"])
def test_flat_no_shadows_gradients_or_motion(banned: str) -> None:
    assert banned not in CSS_CODE.lower(), banned


def test_card_surface_and_hairline_follow_the_nonce_gate_palette() -> None:
    assert re.search(r"\.card\s*\{[^}]*background:\s*var\(--card\)[^}]*border:\s*1px solid var\(--line\)", CSS)
    assert "--card: #ECE7DD" in CSS and "--line: #D8D1C4" in CSS and "--paper: #F5F2EC" in CSS
    assert "--green: #2F5D50" in CSS and "--red: #B83B2A" in CSS


# ---- responsive: nothing may push the page wider than the viewport -----------------------------


def _media_block(query: str) -> str:
    """The text between the braces of ``@media <query> { ... }`` (braces counted, so nested rules are kept)."""
    start = CSS_CODE.index(f"@media {query}")
    depth, i = 0, CSS_CODE.index("{", start)
    begin = i + 1
    while True:
        depth += CSS_CODE[i] == "{"
        depth -= CSS_CODE[i] == "}"
        if depth == 0:
            return CSS_CODE[begin:i]
        i += 1


def _declarations(selector: str, css: str = CSS_CODE) -> str:
    """Every declaration block whose selector list contains ``selector`` exactly, joined."""
    bodies = []
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if selector in {part.strip() for part in sel.split(",")}:
            bodies.append(body)
    return " ".join(bodies)


def test_the_page_declares_a_mobile_viewport() -> None:
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in HTML


def test_main_grid_has_a_shrinkable_column_and_every_grid_item_may_shrink() -> None:
    """A wide table's min-content width must not stretch the grid track (the 390px page was ~1007px wide)."""
    assert re.search(r"grid-template-columns:\s*minmax\(0,\s*1fr\)", _declarations("main")), "main needs one minmax(0, 1fr) column, not an auto track"
    for selector in ("main > *", ".tiles > *", ".cols > *", ".card"):
        assert re.search(r"min-width:\s*0\b", _declarations(selector)), f"{selector} needs min-width: 0"


def test_scroll_boxes_keep_a_wide_table_inside_the_card() -> None:
    scroll = _declarations(".scroll")
    assert re.search(r"overflow-x:\s*auto", scroll) and re.search(r"max-width:\s*100%", scroll)
    tables = len(re.findall(r"<table\b", HTML))
    wrapped = len(re.findall(r'<div class="scroll">\s*<table\b', HTML))
    assert tables == wrapped >= 4, "every table in the page sits directly in a .scroll box"
    assert "h('div', { class: 'scroll' }, h('table'" in JS, "the replay table, built by the script, is wrapped in .scroll too"


def test_phone_breakpoint_collapses_tiles_and_columns_without_overflow() -> None:
    phone = _media_block("(max-width: 720px)")
    assert re.search(r"\.tiles\s*\{[^}]*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)", phone), "tiles become 2 x 2"
    assert re.search(r"\.cols\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)", phone), "the two-up tables stack"
    assert re.search(r"\.tiles\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)", _media_block("(max-width: 360px)")), "tiles are one column on the narrowest phones"
    for selector in (".tiles", ".cols"):  # the fluid track may never be wider than its container
        assert "min(" in _declarations(selector), selector


def test_long_model_names_scroll_or_break_at_hyphens_never_mid_word() -> None:
    wrap = _declarations("td.wrap")
    assert re.search(r"overflow-wrap:\s*normal", wrap) and re.search(r"word-break:\s*normal", wrap)
    assert "anywhere" not in wrap and "break-word" not in wrap and "break-all" not in wrap
    assert "anywhere" in _declarations(".replay td.wrap"), "only the replay header, which lists ids and hashes, may wrap anywhere"


# ---- packaging -------------------------------------------------------------------------------


def test_ui_files_are_declared_as_package_data_so_wheel_and_docker_carry_them() -> None:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = cfg["tool"]["setuptools"]["package-data"]["home_guardrail"]
    assert {"ui/*.html", "ui/*.css", "ui/*.js"} <= set(patterns)
    for name in ASSETS.values():
        assert (UI_DIR / name).is_file()
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY src ./src" in dockerfile, "the image builds from src/, where the ui/ folder lives"
    assert "src" not in (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
