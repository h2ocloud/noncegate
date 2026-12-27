"""Configuration parsing and the deployment contract (compose, Dockerfile, .env.example, licensing)."""

from __future__ import annotations

import re
import secrets
from pathlib import Path

import pytest

from home_guardrail.config import DEFAULT_HOST, DEFAULT_PORT, ConfigError, Settings, is_usable_token, load_dotenv

ROOT = Path(__file__).resolve().parents[1]


# ---- Settings -----------------------------------------------------------------------


def test_defaults_are_safe_and_fail_closed() -> None:
    s = Settings.from_env({})
    assert s.host == DEFAULT_HOST == "127.0.0.1" and s.is_loopback
    assert s.port == DEFAULT_PORT == 8180
    assert not s.api_auth_configured and not s.mcp_auth_configured and not s.upstream_configured
    assert s.on_untrusted_injection == "block" and s.on_user_injection == "flag"
    assert s.ledger_store_bodies is True and s.max_body_bytes == 1_048_576


def test_secrets_never_appear_in_repr() -> None:
    s = Settings(api_token="x" * 40, mcp_token="y" * 40, upstream_api_key="z" * 40)
    assert "xxxx" not in repr(s) and "yyyy" not in repr(s) and "zzzz" not in repr(s)


def test_reserved_ports_make_a_clash_a_start_up_error() -> None:
    env = {"GUARDRAIL_RESERVED_PORTS": "9001, 9002,9003"}
    for port in (9001, 9002, 9003):
        with pytest.raises(ConfigError, match="GUARDRAIL_RESERVED_PORTS"):
            Settings.from_env({**env, "GUARDRAIL_PORT": str(port)})
    assert Settings.from_env({**env, "GUARDRAIL_PORT": "9004"}).port == 9004
    assert Settings.from_env(env).port == DEFAULT_PORT, "the default port is not in the example list"
    for bad in ("abc", "0", "70000", "9001;9002"):
        with pytest.raises(ConfigError):
            Settings.from_env({"GUARDRAIL_RESERVED_PORTS": bad})


@pytest.mark.parametrize(
    "env",
    [
        {"GUARDRAIL_PORT": "abc"},
        {"GUARDRAIL_PORT": "70000"},
        {"GUARDRAIL_ON_UNTRUSTED_INJECTION": "ignore"},
        {"GUARDRAIL_ON_USER_INJECTION": "maybe"},
        {"GUARDRAIL_LEDGER_STORE_BODIES": "perhaps"},
        {"UPSTREAM_LLM_BASE_URL": "ftp://x/v1"},
        {"UPSTREAM_LLM_BASE_URL": "llm.example/v1"},
        {"GUARDRAIL_MAX_BODY_BYTES": "10"},
        {"UPSTREAM_LLM_TIMEOUT_S": "0"},
    ],
)
def test_invalid_values_stop_start_up_instead_of_weakening_policy(env: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        Settings.from_env(env)


def test_values_are_read_and_normalised() -> None:
    s = Settings.from_env(
        {
            "GUARDRAIL_API_TOKEN": "  a-long-random-token-0123456789  ",
            "UPSTREAM_LLM_BASE_URL": "http://llm.example:8000/v1/",
            "GUARDRAIL_ON_UNTRUSTED_INJECTION": "DEGRADE",
            "GUARDRAIL_LEDGER_STORE_BODIES": "off",
            "GUARDRAIL_ALLOWED_ORIGINS": "https://a.example/, https://b.example",
            "GUARDRAIL_HOST": "0.0.0.0",
        }
    )
    assert s.api_token == "a-long-random-token-0123456789" and s.api_auth_configured
    assert s.upstream_base_url == "http://llm.example:8000/v1" and s.upstream_configured
    assert s.on_untrusted_injection == "degrade" and s.ledger_store_bodies is False
    assert s.allowed_origins == ("https://a.example", "https://b.example")
    assert not s.is_loopback


@pytest.mark.parametrize(
    ("token", "usable"),
    [
        ("", False),
        ("short", False),
        ("a" * 15, False),
        ("a" * 16, True),
        ("0123456789abcdef", True),
        ("change-me-change-me-change-me", False),
        ("CHANGE_ME_generate_with_openssl", False),
        ("replace-with-a-real-token", False),
        ("your-token-goes-here-123", False),
        ("<paste-token-here-please>", False),
        ("password1234567890", False),
    ],
)
def test_token_usability(token: str, usable: bool) -> None:
    assert is_usable_token(token) is usable


def test_a_generated_token_is_usable() -> None:
    for _ in range(20):
        assert is_usable_token(secrets.token_hex(16)) and is_usable_token(secrets.token_urlsafe(24))


def test_load_dotenv_reads_without_overriding(tmp_path: Path) -> None:
    f = tmp_path / ".env"
    f.write_text("# c\n\nA=1\nexport B='two words'\nC=\"3\"\nD=4 # note\nE=\nBAD LINE\nKEEP=from-file\n")
    env = {"KEEP": "from-env"}
    assert load_dotenv(f, env) == 5
    assert env == {"KEEP": "from-env", "A": "1", "B": "two words", "C": "3", "D": "4", "E": ""}
    assert load_dotenv(tmp_path / "missing.env", {}) == 0


# ---- .env.example -------------------------------------------------------------------


def _parse_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    load_dotenv(path, env)
    return env


def test_env_example_is_placeholders_only_and_fails_closed() -> None:
    env = _parse_env(ROOT / ".env.example")
    assert env["GUARDRAIL_API_TOKEN"] == "" and env["GUARDRAIL_MCP_TOKEN"] == "" and env["UPSTREAM_LLM_API_KEY"] == ""
    settings = Settings.from_env(env)  # every shipped value must be valid
    assert not settings.api_auth_configured and not settings.mcp_auth_configured, "copying the example unchanged must not yield a working password"
    assert settings.port == 8180 and env["GUARDRAIL_PUBLISH_HOST"] == "127.0.0.1"
    assert settings.upstream_base_url == "http://host.docker.internal:8000/v1"


def test_env_example_contains_nothing_secret_shaped_or_private() -> None:
    text = (ROOT / ".env.example").read_text()
    assert not re.search(r"\b(?:sk-|ghp_|AKIA|AIza|xox[abp]-)", text)
    assert not re.search(r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+)\b", text)
    for key, value in _parse_env(ROOT / ".env.example").items():
        assert len(value) < 80 and not re.fullmatch(r"[0-9a-f]{32,}", value), f"{key} looks like a real secret"


# ---- compose / Dockerfile -----------------------------------------------------------

BANNED = ("postgres", "kafka", "zookeeper", "opensearch", "clickhouse", "neo4j", "qdrant", "redis", "ollama", "litellm", "elasticsearch", "grafana", "prometheus")


def test_compose_is_a_single_small_loopback_service() -> None:
    text = (ROOT / "docker-compose.yml").read_text()
    services = re.search(r"^services:\n(.*?)^\S", text + "\nx", re.S | re.M).group(1)
    names = re.findall(r"^  ([a-z][\w-]*):\s*$", services, re.M)
    assert names == ["guardrail"], names
    lowered = text.lower()
    for banned in BANNED:
        assert banned not in lowered, f"{banned} was removed from this stack"
    assert '"${GUARDRAIL_PUBLISH_HOST:-127.0.0.1}:${GUARDRAIL_PORT:-8180}:8180"' in text, "must publish on loopback and 8180 by default"
    assert re.search(r"mem_limit:\s*(?:256|384|512)m", text)
    assert "env_file: .env" in text and "read_only: true" in text and "cap_drop" in text and "no-new-privileges" in text
    assert "guardrail-data:/data" in text, "the ledger must be on a named volume"


def test_dockerfile_is_small_non_root_and_multi_arch_safe() -> None:
    text = (ROOT / "Dockerfile").read_text()
    assert text.count("FROM ") == 2 and "python:3.12-slim" in text
    assert re.search(r"^USER guardrail$", text, re.M) and "--uid 10001" in text
    assert "HEALTHCHECK" in text and "/healthz" in text
    assert "GUARDRAIL_LEDGER_PATH=/data/ledger.sqlite3" in text
    assert "EXPOSE 8180" in text and "8180" in text
    assert not re.search(r"amd64|arm64|x86_64|aarch64", text.replace("linux/amd64 and linux/arm64", "").replace("linux/amd64,linux/arm64", "")), "no architecture-specific steps"
    assert "apt-get" not in text, "pure-Python dependencies only: no system packages to compile or pin"


def test_runtime_dependencies_are_small_and_pure_python() -> None:
    text = (ROOT / "pyproject.toml").read_text()
    deps = re.search(r"dependencies = \[(.*?)\]", text, re.S).group(1)
    names = sorted(re.findall(r'"([A-Za-z0-9_.-]+)', deps))
    assert names == ["fastapi", "httpx", "uvicorn"], names


# ---- licensing and attribution ------------------------------------------------------


def test_license_files_and_attribution_are_kept() -> None:
    assert "GNU AFFERO GENERAL PUBLIC LICENSE" in (ROOT / "LICENSE").read_text()
    mit = (ROOT / "LICENSE.MIT").read_text()
    assert "MIT License" in mit and "Copyright (c) 2024-present AiSOC contributors" in mit
    readme = (ROOT / "README.md").read_text()
    for needle in ("beenuar/AiSOC", "AGPL-3.0", "LICENSE.MIT", "fork"):
        assert needle in readme, f"README must mention {needle!r}"


def test_ported_modules_carry_their_provenance() -> None:
    for name in ("envelope", "sanitizer", "tool_results"):
        head = (ROOT / "src" / "home_guardrail" / "prompting" / f"{name}.py").read_text()[:1500]
        assert "AiSOC" in head and "AGPL" in head, f"{name}.py must say where it came from"


def test_gitignore_keeps_secrets_and_ledgers_out() -> None:
    lines = (ROOT / ".gitignore").read_text().splitlines()
    for needed in (".env", "*.sqlite3", "data/", ".venv/"):
        assert needed in lines
    assert "!.env.example" in lines


# ---- NonceGate branding, backward compatibility and de-identification ----------------


def test_package_is_branded_noncegate_and_keeps_the_old_command_and_import_path() -> None:
    text = (ROOT / "pyproject.toml").read_text()
    assert 'name = "noncegate"' in text and "NonceGate" in text
    scripts = re.search(r"\[project\.scripts\](.*?)(?:\n\[|\Z)", text, re.S).group(1)
    assert 'noncegate = "home_guardrail.__main__:main"' in scripts
    assert 'home-guardrail = "home_guardrail.__main__:main"' in scripts, "the old command stays as an alias"
    assert (ROOT / "src" / "home_guardrail" / "__main__.py").exists(), "the import path is unchanged"


def test_public_files_use_the_new_repo_name_and_link_the_landing_page() -> None:
    for name in ("README.md", "README.zh-TW.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "h2ocloud/noncegate" in text and "https://h2ocloud.github.io/noncegate/" in text, name
        assert "local-llm-guardrail.git" not in text, name
    for name in ("Dockerfile", "docker-compose.yml", ".env.example", "NOTICE"):
        assert "NonceGate" in (ROOT / name).read_text(encoding="utf-8") or "noncegate" in (ROOT / name).read_text(encoding="utf-8"), name
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "beenuar/AiSOC" in notice and "AGPL" in notice, "upstream attribution stays"


def test_no_internal_machine_names_in_published_files() -> None:
    # Built from fragments so this very file never contains the strings it forbids (the secret-scan gate reads tests too).
    fragments = [("spa", "rk"), ("oracle", "-a1"), ("\\.ts", "\\.net"), ("how", "ard", "nb"), ("/ho", "me/how", "ard"), ("/Us", "ers/how", "ard")]
    banned = re.compile("|".join("".join(f) for f in fragments), re.I)
    files = [p for p in ROOT.rglob("*") if p.is_file() and p.suffix in {".md", ".toml", ".yml", ".yaml", ".html", ".css", ".js", ".py", ".txt", ""} and ".git/" not in p.as_posix()]
    skip = {".venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache", "build", "dist"}
    for p in files:
        if skip & set(p.relative_to(ROOT).parts) or p.name.endswith(".egg-info"):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        assert not banned.search(text), f"internal name in {p.relative_to(ROOT)}"
