"""Runtime configuration, read once from the environment.

Everything is an environment variable so the same image works under Docker
Compose (``env_file: .env``) and from a shell. ``load_dotenv`` is a deliberately
tiny reader for a local ``.env`` file (no new dependency); it never overrides a
variable that is already set.

Fail-closed posture
-------------------
* No API token configured (or one that is short or a known placeholder)  ->
  every authenticated endpoint refuses. There is no built-in default password.
* The service binds ``127.0.0.1`` unless told otherwise.
* Invalid enum values raise at start-up instead of silently falling back to a
  weaker policy.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "MIN_TOKEN_LENGTH",
    "ConfigError",
    "Settings",
    "is_usable_token",
    "load_dotenv",
]

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8180

#: A token shorter than this is treated as "not configured". 16 characters of
#: ``openssl rand -hex`` is already 64 bits; the documented command makes 256.
MIN_TOKEN_LENGTH = 16

_PLACEHOLDER_PREFIXES = (
    "change",
    "replace",
    "your",
    "example",
    "placeholder",
    "xxxx",
    "todo",
    "password",
    "secret",
    "token",
    "test",
    "paste",
    "insert",
    "enter",
    "fill",
    "generate",
    "dummy",
    "sample",
    "default",
    "none",
    "null",
)

_INJECTION_MODES = ("block", "degrade", "flag")
_USER_INJECTION_MODES = ("block", "degrade", "flag", "ignore")

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


class ConfigError(ValueError):
    """The environment holds a value the service refuses to start with."""


def is_usable_token(token: str) -> bool:
    """A token is usable when it is long enough and not an obvious placeholder."""
    token = token.strip()
    if len(token) < MIN_TOKEN_LENGTH:
        return False
    lowered = token.lower().lstrip("<[{_-")
    return not lowered.startswith(_PLACEHOLDER_PREFIXES)


def load_dotenv(path: str | os.PathLike[str] = ".env", environ: dict[str, str] | None = None) -> int:
    """Load ``KEY=VALUE`` lines from ``path`` into ``environ`` without overriding.

    Returns how many variables were set. A missing file is not an error. Supports
    ``#`` comments, blank lines, an optional ``export`` prefix and single or
    double quotes around the value. There is no interpolation.
    """
    target = os.environ if environ is None else environ
    file = Path(path)
    if not file.is_file():
        return 0
    loaded = 0
    for raw in file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if key and key not in target:
            target[key] = value
            loaded += 1
    return loaded


def _bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(f"{key} must be a boolean (true/false), got {raw!r}")


def _int(env: Mapping[str, str], key: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{key} must be an integer, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{key} must be between {minimum} and {maximum}, got {value}")
    return value


def _float(env: Mapping[str, str], key: str, default: float, *, minimum: float, maximum: float) -> float:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{key} must be a number, got {raw!r}") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{key} must be between {minimum} and {maximum}, got {value}")
    return value


def _port_list(env: Mapping[str, str], key: str) -> frozenset[int]:
    out: set[int] = set()
    for item in (env.get(key) or "").split(","):
        item = item.strip()
        if not item:
            continue
        if not item.isdigit() or not 1 <= int(item) <= 65535:
            raise ConfigError(f"{key} must be a comma-separated list of ports, got {item!r}")
        out.add(int(item))
    return frozenset(out)


def _choice(env: Mapping[str, str], key: str, default: str, choices: tuple[str, ...]) -> str:
    value = (env.get(key) or default).strip().lower()
    if value not in choices:
        raise ConfigError(f"{key} must be one of {', '.join(choices)}, got {value!r}")
    return value


@dataclass(frozen=True)
class Settings:
    """All tunables. Construct directly in tests; use :meth:`from_env` otherwise."""

    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    #: Bearer token for the OpenAI-compatible proxy and the ledger/approval API.
    api_token: str = field(default="", repr=False)
    #: Separate Bearer token for the read-only MCP endpoint. No fallback to ``api_token``.
    mcp_token: str = field(default="", repr=False)
    #: ``Origin`` values an MCP request may carry (browsers send one, CLIs do not).
    allowed_origins: tuple[str, ...] = ()

    upstream_base_url: str = ""
    upstream_api_key: str = field(default="", repr=False)
    upstream_timeout_s: float = 120.0

    ledger_path: str = "data/ledger.sqlite3"
    #: Keep the (secret-redacted) request and delivered response so an event can be replayed.
    ledger_store_bodies: bool = True
    ledger_retention_days: int = 90

    max_body_bytes: int = 1_048_576
    max_untrusted_chars: int = 32_000

    #: What to do when *untrusted* content (tool results, flagged documents) trips a high-severity rule.
    on_untrusted_injection: str = "block"
    #: Same, for text the user typed. Users are trusted, so the default only records it.
    on_user_injection: str = "flag"
    #: Extra decoded views and generic/Chinese rules on top of the ported scanner (see hardening.py).
    extra_rules: bool = True

    approval_ttl_s: int = 3600

    # ---- derived -----------------------------------------------------------------

    @property
    def api_auth_configured(self) -> bool:
        return is_usable_token(self.api_token)

    @property
    def mcp_auth_configured(self) -> bool:
        return is_usable_token(self.mcp_token)

    @property
    def upstream_configured(self) -> bool:
        return bool(self.upstream_base_url.strip())

    @property
    def is_loopback(self) -> bool:
        return self.host in {"127.0.0.1", "localhost", "::1"}

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env
        port = _int(e, "GUARDRAIL_PORT", DEFAULT_PORT, minimum=1, maximum=65535)
        # Ports other services on this machine already use. Listing them in GUARDRAIL_RESERVED_PORTS makes a
        # clash a start-up error instead of a confusing bind failure (or worse, a silently shadowed service).
        reserved = _port_list(e, "GUARDRAIL_RESERVED_PORTS")
        if port in reserved:
            raise ConfigError(f"GUARDRAIL_PORT {port} is listed in GUARDRAIL_RESERVED_PORTS; pick a different port")
        base_url = (e.get("UPSTREAM_LLM_BASE_URL") or "").strip()
        if base_url and not base_url.startswith(("http://", "https://")):
            raise ConfigError("UPSTREAM_LLM_BASE_URL must start with http:// or https://")
        origins = tuple(o.strip().rstrip("/") for o in (e.get("GUARDRAIL_ALLOWED_ORIGINS") or "").split(",") if o.strip())
        return cls(
            host=(e.get("GUARDRAIL_HOST") or DEFAULT_HOST).strip(),
            port=port,
            api_token=(e.get("GUARDRAIL_API_TOKEN") or "").strip(),
            mcp_token=(e.get("GUARDRAIL_MCP_TOKEN") or "").strip(),
            allowed_origins=origins,
            upstream_base_url=base_url.rstrip("/"),
            upstream_api_key=(e.get("UPSTREAM_LLM_API_KEY") or "").strip(),
            upstream_timeout_s=_float(e, "UPSTREAM_LLM_TIMEOUT_S", 120.0, minimum=1.0, maximum=3600.0),
            ledger_path=(e.get("GUARDRAIL_LEDGER_PATH") or "data/ledger.sqlite3").strip(),
            ledger_store_bodies=_bool(e, "GUARDRAIL_LEDGER_STORE_BODIES", True),
            ledger_retention_days=_int(e, "GUARDRAIL_LEDGER_RETENTION_DAYS", 90, minimum=0, maximum=3650),
            max_body_bytes=_int(e, "GUARDRAIL_MAX_BODY_BYTES", 1_048_576, minimum=1024, maximum=64 * 1024 * 1024),
            max_untrusted_chars=_int(e, "GUARDRAIL_MAX_UNTRUSTED_CHARS", 32_000, minimum=500, maximum=1_000_000),
            on_untrusted_injection=_choice(e, "GUARDRAIL_ON_UNTRUSTED_INJECTION", "block", _INJECTION_MODES),
            on_user_injection=_choice(e, "GUARDRAIL_ON_USER_INJECTION", "flag", _USER_INJECTION_MODES),
            extra_rules=_bool(e, "GUARDRAIL_EXTRA_RULES", True),
            approval_ttl_s=_int(e, "GUARDRAIL_APPROVAL_TTL_S", 3600, minimum=30, maximum=7 * 86400),
        )
