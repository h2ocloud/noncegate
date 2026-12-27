#!/usr/bin/env python3
"""Standalone Telegram anomaly watcher for NonceGate.

This is an *external*, optional helper. It runs next to NonceGate (a cron job, a launchd/systemd unit, a terminal)
and is the only piece that ever talks to Telegram. The NonceGate proxy itself is untouched: it gains no outbound
connection, no Telegram code and no new dependency, so it stays fully offline.

What it does
------------
It polls the local, read-only ``GET /v1/ledger`` endpoint, remembers the newest event it has handled in a small
state file, and sends one Telegram message per *anomalous* event:

* ``blocked``           the request was refused by the injection fence
* ``tool_blocked``      a dangerous tool call was removed from the model's reply
* ``approval_required`` a tool call is waiting for human approval
* ``secret_redaction``  a secret or personal identifier was masked in the reply

Normal ``allowed`` traffic is never sent.

What a message may contain (a whitelist, not a filter)
------------------------------------------------------
The text is *assembled* from a fixed set of fields, never produced by serialising an event:

    event id · anomaly type(s) · timestamp · rule names · redaction kinds and counts ·
    tool-gate decision counts · approval numbers · one fixed sentence per type

Prompts, replies, tool names, tool arguments, model names, client labels, rule excerpts and secret values are
never read into the message. Every identifier that does go in is checked against a strict character set first.

Standard library only. Python 3.11+.

    python scripts/telegram_watcher.py --once          # one poll, then exit (cron, tests)
    python scripts/telegram_watcher.py                 # poll until interrupted
    python scripts/telegram_watcher.py --dry-run --once    # print what would be sent; needs no Telegram settings
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

__all__ = [
    "Alert",
    "Config",
    "ConfigError",
    "LedgerClient",
    "LedgerError",
    "StateFile",
    "TelegramClient",
    "TelegramError",
    "Watcher",
    "build_alert",
    "classify",
    "format_message",
    "main",
]

log = logging.getLogger("noncegate.telegram_watcher")

DEFAULT_BASE_URL = "http://127.0.0.1:8180"
DEFAULT_STATE_FILE = "data/telegram-watcher.state.json"
DEFAULT_ENV_FILE = ".env.telegram-watcher"
DEFAULT_INTERVAL_S = 15.0
DEFAULT_MAX_ALERTS = 10
TELEGRAM_API = "https://api.telegram.org"

_PAGE_LIMIT = 500  # the largest page GET /v1/ledger serves
_FIRST_PAGE = 50  # a normal poll finds a handful of new events; only a backlog is walked in big pages
_MAX_PAGES = 40  # at most 20k events behind the cursor are looked at in one poll
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_TEXT = 3500  # Telegram allows 4096 characters
_MAX_BACKOFF_S = 300.0
_STATE_VERSION = 1

# ---------------------------------------------------------------------------------------------- the whitelist

TAG_BLOCKED = "blocked"
TAG_TOOL_BLOCKED = "tool_blocked"
TAG_APPROVAL = "approval_required"
TAG_REDACTION = "secret_redaction"
TAG_ORDER = (TAG_BLOCKED, TAG_TOOL_BLOCKED, TAG_APPROVAL, TAG_REDACTION)

#: One fixed, non-sensitive sentence per anomaly type. Nothing from the event is interpolated into these.
TAG_NOTES = {
    TAG_BLOCKED: "the request was refused before it reached the model",
    TAG_TOOL_BLOCKED: "a dangerous tool call was removed from the model's reply",
    TAG_APPROVAL: "a tool call is waiting for human approval",
    TAG_REDACTION: "secrets or personal identifiers were masked in the reply",
}

#: Tool-gate decisions that may be counted in a message (fixed vocabulary).
_COUNTED_DECISIONS = ("deny", "approval_required")
#: Rule-hit kinds that are bookkeeping, not findings.
_NOISE_KINDS = {"untrusted_truncated", "approval.consumed"}
_REDACT_PREFIX = "redact:"

_IDENT = re.compile(r"[A-Za-z0-9_.:\-]{1,64}")
_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)?")
_MAX_RULES = 8
_MAX_REDACTION_KINDS = 8
_MAX_APPROVALS = 5


def _ident(value: Any) -> str | None:
    """``value`` if it is a short, plain identifier (letters, digits and ``_ . : -``); otherwise ``None``."""
    return value if isinstance(value, str) and _IDENT.fullmatch(value) else None


def _int(value: Any, *, low: int = 0, high: int = 10**9) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if low <= value <= high else None


@dataclass(frozen=True)
class Alert:
    """Everything a notification may say about one event. Built only by :func:`build_alert`."""

    event_id: int
    ts: str
    tags: tuple[str, ...]
    rules: tuple[str, ...] = ()
    #: ``(kind, count)``; a count of 0 means the count was not available.
    redactions: tuple[tuple[str, int], ...] = ()
    #: ``(decision, count)`` for the counted tool-gate decisions.
    tool_decisions: tuple[tuple[str, int], ...] = ()
    approval_ids: tuple[int, ...] = ()


def classify(summary: Mapping[str, Any]) -> tuple[str, ...]:
    """Anomaly types of one ``GET /v1/ledger`` event summary. Empty for normal traffic."""
    found: set[str] = set()
    verdict = summary.get("verdict")
    if verdict == "blocked":
        found.add(TAG_BLOCKED)
    if verdict == "tool_blocked":
        found.add(TAG_TOOL_BLOCKED)
    tools = summary.get("tool_decisions")
    if isinstance(tools, list) and any(isinstance(t, Mapping) and t.get("decision") == "approval_required" for t in tools):
        found.add(TAG_APPROVAL)
    kinds = summary.get("hit_kinds")
    if isinstance(kinds, list) and any(isinstance(k, str) and k.startswith(_REDACT_PREFIX) for k in kinds):
        found.add(TAG_REDACTION)
    return tuple(tag for tag in TAG_ORDER if tag in found)


def build_alert(summary: Mapping[str, Any], detail: Mapping[str, Any] | None = None) -> Alert | None:
    """Pick the allowed fields out of a summary (and, optionally, the event detail fetched without bodies).

    ``None`` if the event is not an anomaly or has no usable id. Anything not on the whitelist is simply never read.
    """
    tags = classify(summary)
    event_id = _int(summary.get("id"), low=1)
    if not tags or event_id is None:
        return None
    ts_raw = summary.get("ts")
    ts = ts_raw if isinstance(ts_raw, str) and _TIMESTAMP.fullmatch(ts_raw) else "unknown"

    # Rule names: rule-hit kinds only (never their excerpts), plus tool-gate rule ids.
    detail = detail or {}
    kinds: list[Any] = []
    listed = summary.get("hit_kinds")
    kinds.extend(listed if isinstance(listed, list) else [])
    hits = detail.get("hits")
    if isinstance(hits, list):
        kinds.extend(h.get("kind") for h in hits if isinstance(h, Mapping))
    calls = [c for c in detail.get("tool_calls") or [] if isinstance(c, Mapping)]
    for call in calls:
        kinds.extend(r.get("id") for r in call.get("rules") or [] if isinstance(r, Mapping))
    clean = {k for k in (_ident(x) for x in kinds) if k and k not in _NOISE_KINDS}
    rules = tuple(sorted(k for k in clean if not k.startswith(_REDACT_PREFIX)))[:_MAX_RULES]

    # Redaction kinds and counts: the per-kind counts the ledger keeps in the event's meta, else the kinds alone.
    counts: dict[str, int] = {}
    meta = detail.get("meta")
    reported = meta.get("redactions") if isinstance(meta, Mapping) else None
    if isinstance(reported, Mapping):
        for kind, n in reported.items():
            name, count = _ident(kind), _int(n, low=0, high=10**6)
            if name and count:
                counts[name] = count
    for kind in sorted(clean):
        if kind.startswith(_REDACT_PREFIX):
            counts.setdefault(kind[len(_REDACT_PREFIX) :], 0)
    redactions = tuple(sorted(counts.items()))[:_MAX_REDACTION_KINDS]

    tally: dict[str, int] = {}
    for tool in summary.get("tool_decisions") or []:
        if isinstance(tool, Mapping) and tool.get("decision") in _COUNTED_DECISIONS:
            tally[tool["decision"]] = tally.get(tool["decision"], 0) + 1
    tool_decisions = tuple((d, tally[d]) for d in _COUNTED_DECISIONS if d in tally)

    approvals = sorted({a for a in (_int(c.get("approval_id"), low=1) for c in calls) if a})
    return Alert(event_id, ts, tags, rules, redactions, tool_decisions, tuple(approvals[:_MAX_APPROVALS]))


def format_message(alert: Alert) -> str:
    """The Telegram text for one alert. Plain text, assembled from whitelisted fields only."""
    lines = [
        f"NonceGate alert - event #{alert.event_id}",
        f"type: {', '.join(alert.tags)}",
        f"time: {alert.ts}",
    ]
    if alert.rules:
        lines.append(f"rules: {', '.join(alert.rules)}")
    if alert.redactions:
        lines.append("redacted: " + ", ".join(f"{kind} x{n}" if n else kind for kind, n in alert.redactions))
    if alert.tool_decisions:
        lines.append("tool calls: " + ", ".join(f"{decision} x{n}" for decision, n in alert.tool_decisions))
    if alert.approval_ids:
        lines.append("approvals: " + ", ".join(f"#{a}" for a in alert.approval_ids))
    lines.append("note: " + "; ".join(TAG_NOTES[t] for t in alert.tags))
    return "\n".join(lines)[:_MAX_TEXT]


def format_overflow(first_id: int, last_id: int, tags: Mapping[str, int]) -> str:
    """One message that stands in for alerts beyond the per-poll cap: counts and an id range, nothing else."""
    parts = ", ".join(f"{tag} x{tags[tag]}" for tag in TAG_ORDER if tags.get(tag))
    return f"NonceGate alert - more events\nevents #{first_id} to #{last_id} were not sent one by one\ncounts: {parts}\nreview them in the read-only report (/ui)"[:_MAX_TEXT]


# ---------------------------------------------------------------------------------------------- errors / config


class ConfigError(ValueError):
    """Bad or missing configuration. The message never contains a value."""


class LedgerError(Exception):
    """The NonceGate API could not be read. ``status`` is the HTTP status, or ``None`` for a connection problem."""

    def __init__(self, status: int | None, what: str) -> None:
        super().__init__(what)
        self.status = status

    @property
    def fatal(self) -> bool:
        return self.status in (401, 403, 503)


class TelegramError(Exception):
    """A Telegram send failed. Carries a status and class names only, never a URL (the URL holds the bot token)."""

    def __init__(self, status: int | None, what: str, retry_after: float | None = None) -> None:
        super().__init__(what)
        self.status = status
        self.retry_after = retry_after

    @property
    def fatal(self) -> bool:
        """The bot token or chat id is wrong: retrying cannot help."""
        return self.status in (401, 403, 404)

    @property
    def skippable(self) -> bool:
        """Telegram rejected this one message; the next one may be fine."""
        return self.status == 400


@dataclass(frozen=True)
class Config:
    bot_token: str = field(repr=False)
    chat_id: str
    base_url: str
    api_token: str = field(repr=False)
    state_file: Path
    interval_s: float
    max_alerts: int


_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def load_env_file(path: str | os.PathLike[str], environ: dict[str, str]) -> int:
    """Load ``KEY=VALUE`` lines into ``environ`` without overriding what is already set. A missing file is fine."""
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
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if key and key not in environ:
            environ[key] = value
            loaded += 1
    return loaded


def _number(env: Mapping[str, str], key: str, default: float, *, low: float, high: float) -> float:
    raw = (env.get(key) or "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{key} must be a number") from None
    if not low <= value <= high:
        raise ConfigError(f"{key} must be between {low:g} and {high:g}")
    return value


def load_config(args: argparse.Namespace, env: Mapping[str, str], *, need_telegram: bool) -> Config:
    """Build the configuration from the environment, with command-line overrides. Error messages name variables, never values."""
    base_url = (args.base_url or env.get("NONCEGATE_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError("NONCEGATE_BASE_URL must be an http:// or https:// URL")
    if parsed.hostname not in _LOOPBACK and not args.allow_remote:
        raise ConfigError("NONCEGATE_BASE_URL is not a loopback address; the API token would leave this machine. Pass --allow-remote if that is intended")

    api_token = (env.get("NONCEGATE_API_TOKEN") or "").strip()
    if not api_token:
        raise ConfigError("NONCEGATE_API_TOKEN is not set (the same value as GUARDRAIL_API_TOKEN)")

    bot_token = (env.get("TELEGRAM_BOT_TOKEN") or "").strip()
    chat_id = (env.get("TELEGRAM_CHAT_ID") or "").strip()
    if need_telegram:
        if not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_\-]{20,}", bot_token):
            raise ConfigError("TELEGRAM_BOT_TOKEN is missing or not in the form <digits>:<letters>")
        if not re.fullmatch(r"-?\d{3,20}|@[A-Za-z][A-Za-z0-9_]{4,}", chat_id):
            raise ConfigError("TELEGRAM_CHAT_ID is missing or is not a numeric chat id (or @channelname)")

    state_file = Path(args.state_file or env.get("WATCHER_STATE_FILE") or DEFAULT_STATE_FILE).expanduser()
    interval = args.interval if args.interval is not None else _number(env, "WATCHER_POLL_INTERVAL_S", DEFAULT_INTERVAL_S, low=1.0, high=3600.0)
    if not 1.0 <= interval <= 3600.0:
        raise ConfigError("the poll interval must be between 1 and 3600 seconds")
    max_alerts = args.max_alerts if args.max_alerts is not None else int(_number(env, "WATCHER_MAX_ALERTS_PER_POLL", DEFAULT_MAX_ALERTS, low=1, high=100))
    if not 1 <= max_alerts <= 100:
        raise ConfigError("--max-alerts must be between 1 and 100")
    return Config(bot_token, chat_id, base_url, api_token, state_file, interval, max_alerts)


# ---------------------------------------------------------------------------------------------- state


class StateFile:
    """The cursor: the newest event id already handled. Written atomically (temp file + rename), owner-only."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> int | None:
        """The saved cursor, or ``None`` if there is no state file yet. Raises ``ConfigError`` if it is unreadable."""
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError:
            raise ConfigError("the state file cannot be read; check its permissions") from None
        try:
            data = json.loads(raw)
            last_id = data["last_id"]
        except (ValueError, KeyError, TypeError):
            raise ConfigError("the state file is not valid; delete it to start again from the newest event") from None
        if _int(last_id, low=0) is None:
            raise ConfigError("the state file is not valid; delete it to start again from the newest event")
        return int(last_id)

    def save(self, last_id: int) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"version": _STATE_VERSION, "last_id": last_id}, handle)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


# ---------------------------------------------------------------------------------------------- NonceGate API

Fetch = Callable[[str, Mapping[str, Any] | None], Any]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the bearer token must only ever go to the configured address."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _http_fetch(base_url: str, token: str, timeout: float) -> Fetch:
    opener = urllib.request.build_opener(_NoRedirect)

    def fetch(path: str, params: Mapping[str, Any] | None = None) -> Any:
        query = urllib.parse.urlencode({k: str(v) for k, v in (params or {}).items() if v is not None})
        request = urllib.request.Request(
            f"{base_url}{path}{'?' + query if query else ''}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            method="GET",
        )
        try:
            with opener.open(request, timeout=timeout) as response:
                return json.loads(response.read(_MAX_RESPONSE_BYTES))
        except urllib.error.HTTPError as exc:
            raise LedgerError(exc.code, f"NonceGate answered HTTP {exc.code}") from None
        except ValueError:
            raise LedgerError(None, "NonceGate sent a reply that is not JSON") from None
        except OSError as exc:  # URLError, timeouts, refused connections
            raise LedgerError(None, f"cannot reach NonceGate ({type(exc).__name__})") from None

    return fetch


class LedgerClient:
    """Read-only access to ``GET /v1/ledger`` (and one event's detail, fetched without bodies)."""

    def __init__(self, fetch: Fetch) -> None:
        self._fetch = fetch

    def list_events(self, *, limit: int = _PAGE_LIMIT, before_id: int | None = None) -> tuple[list[dict[str, Any]], int | None]:
        """One newest-first page and the ``next_before_id`` cursor (``None`` once the page is not full)."""
        page = self._fetch("/v1/ledger", {"limit": limit, "before_id": before_id})
        if not isinstance(page, Mapping) or not isinstance(page.get("data"), list):
            raise LedgerError(None, "unexpected reply from /v1/ledger")
        events = [e for e in page["data"] if isinstance(e, dict) and _int(e.get("id"), low=1) is not None]
        return events, _int(page.get("next_before_id"), low=1)

    def event_detail(self, event_id: int) -> dict[str, Any] | None:
        """One event without request/response bodies or tool arguments, or ``None`` if it cannot be had."""
        try:
            detail = self._fetch(f"/v1/ledger/{event_id}", {"bodies": "false"})
        except LedgerError as exc:
            if exc.fatal:
                raise
            return None
        return detail if isinstance(detail, dict) else None


# ---------------------------------------------------------------------------------------------- Telegram

Transport = Callable[[str, bytes, Mapping[str, str], float], tuple[int, bytes]]


def _urllib_transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as response:
            return response.status, response.read(_MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(_MAX_RESPONSE_BYTES)
    except OSError as exc:
        raise TelegramError(None, f"cannot reach Telegram ({type(exc).__name__})") from None


class TelegramClient:
    """``sendMessage`` and nothing else. The bot token lives only in the request URL and is never logged."""

    def __init__(self, bot_token: str, chat_id: str, *, api_base: str = TELEGRAM_API, transport: Transport | None = None, timeout: float = 15.0) -> None:
        self._url = f"{api_base.rstrip('/')}/bot{bot_token}/sendMessage"
        self._chat_id = chat_id
        self._transport = transport or _urllib_transport
        self._timeout = timeout

    def send(self, text: str) -> None:
        payload = {"chat_id": self._chat_id, "text": text[:_MAX_TEXT], "disable_web_page_preview": True}
        body = json.dumps(payload, ensure_ascii=True).encode("ascii")
        try:
            status, reply = self._transport(self._url, body, {"Content-Type": "application/json"}, self._timeout)
        except TelegramError:
            raise
        except Exception as exc:
            raise TelegramError(None, f"send failed ({type(exc).__name__})") from None
        if status == 200:
            return
        retry_after: float | None = None
        try:
            parameters = json.loads(reply).get("parameters", {})
            value = parameters.get("retry_after") if isinstance(parameters, dict) else None
            retry_after = float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None
        except (ValueError, AttributeError):
            retry_after = None
        raise TelegramError(status, f"Telegram answered HTTP {status}", retry_after)


class Notifier(Protocol):
    def send(self, text: str) -> None: ...


class PrintNotifier:
    """``--dry-run``: show the message instead of sending it."""

    def send(self, text: str) -> None:
        print(text)
        print("---")


# ---------------------------------------------------------------------------------------------- the watcher


_SENT, _SKIPPED, _STOP = "sent", "skipped", "stop"


@dataclass
class PollResult:
    new_events: int = 0
    alerts_sent: int = 0
    skipped: int = 0
    overflow: int = 0
    baselined: bool = False
    error: str | None = None
    fatal: bool = False
    retry_after: float | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


class Watcher:
    def __init__(
        self,
        ledger: LedgerClient,
        notifier: Notifier,
        state: StateFile,
        *,
        max_alerts: int = DEFAULT_MAX_ALERTS,
        from_start: bool = False,
        persist: bool = True,
        send_delay_s: float = 1.1,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.ledger = ledger
        self.notifier = notifier
        self.state = state
        self.max_alerts = max_alerts
        self.from_start = from_start
        self.persist = persist
        self.send_delay_s = send_delay_s
        self._sleep = sleep
        self._sent_any = False

    def _save(self, last_id: int) -> None:
        if self.persist:
            self.state.save(last_id)

    def _newer_than(self, cursor: int, first_page: list[dict[str, Any]], first_next: int | None) -> list[dict[str, Any]]:
        """Every event with an id above ``cursor``, oldest first. Pages newest-first until it reaches the cursor."""
        found: list[dict[str, Any]] = []
        page, next_before = first_page, first_next
        for number in range(_MAX_PAGES):
            found.extend(e for e in page if e["id"] > cursor)
            if next_before is None or not page or page[-1]["id"] <= cursor:
                break
            if number == _MAX_PAGES - 1:
                log.warning("more than %d events behind the cursor; the oldest ones are skipped", _FIRST_PAGE + (_MAX_PAGES - 1) * _PAGE_LIMIT)
                break
            page, next_before = self.ledger.list_events(before_id=next_before)
        return sorted(found, key=lambda e: e["id"])

    def poll_once(self) -> PollResult:
        result = PollResult()
        try:
            return self._poll(result)
        except LedgerError as exc:
            result.error, result.fatal = str(exc), exc.fatal
        except TelegramError as exc:
            result.error, result.fatal, result.retry_after = str(exc), exc.fatal, exc.retry_after
        return result

    def _poll(self, result: PollResult) -> PollResult:
        cursor = self.state.load()
        first_page, first_next = self.ledger.list_events(limit=_FIRST_PAGE)
        head = max((e["id"] for e in first_page), default=0)

        if cursor is None:
            if not self.from_start:
                self._save(head)
                result.baselined = True
                log.info("no state file yet: cursor set to the newest event (#%d); alerts start with the next event", head)
                return result
            cursor = 0
        elif head < cursor:
            self._save(head)
            result.baselined = True
            log.warning("the ledger's newest event (#%d) is behind the saved cursor (#%d); the ledger was replaced. Cursor reset, nothing is replayed", head, cursor)
            return result

        new = self._newer_than(cursor, first_page, first_next)
        result.new_events = len(new)
        alerts = [e for e in new if classify(e)]
        direct, rest = alerts[: self.max_alerts], alerts[self.max_alerts :]

        for event in direct:
            alert = build_alert(event, self.ledger.event_detail(event["id"]))
            if alert is None:
                continue
            outcome = self._deliver(format_message(alert), event["id"], result)
            if outcome == _STOP:
                return result
            self._save(event["id"])
            if outcome == _SENT:
                result.alerts_sent += 1
            else:
                result.skipped += 1

        if rest:
            counts: dict[str, int] = {}
            for event in rest:
                for tag in classify(event):
                    counts[tag] = counts.get(tag, 0) + 1
            if self._deliver(format_overflow(rest[0]["id"], rest[-1]["id"], counts), rest[0]["id"], result) == _STOP:
                return result
            result.overflow = len(rest)
        if new:
            self._save(new[-1]["id"])
        return result

    def _deliver(self, text: str, event_id: int, result: PollResult) -> str:
        """Send one message: ``_SENT``, ``_SKIPPED`` (Telegram rejected just this one) or ``_STOP`` (cursor stays, retried next poll)."""
        if self._sent_any and self.send_delay_s > 0:
            self._sleep(self.send_delay_s)
        try:
            self.notifier.send(text)
        except TelegramError as exc:
            if exc.skippable:
                log.error("Telegram rejected the message for event #%d (HTTP %s); skipping that event", event_id, exc.status)
                return _SKIPPED
            result.error, result.fatal, result.retry_after = str(exc), exc.fatal, exc.retry_after
            return _STOP
        self._sent_any = True
        return _SENT


# ---------------------------------------------------------------------------------------------- command line


class _ScrubFilter(logging.Filter):
    """Belt and braces: if a secret ever reached a log line, mask it."""

    def __init__(self, secrets: Sequence[str]) -> None:
        super().__init__()
        self._secrets = [s for s in secrets if s]

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        for secret in self._secrets:
            message = message.replace(secret, "***")
        record.msg, record.args = message, None
        return True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="telegram_watcher.py",
        description="Poll the local NonceGate ledger and send de-identified Telegram alerts for anomalous events.",
        epilog="Settings come from the environment (or --env-file): TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, NONCEGATE_BASE_URL, "
        "NONCEGATE_API_TOKEN, WATCHER_STATE_FILE, WATCHER_POLL_INTERVAL_S, WATCHER_MAX_ALERTS_PER_POLL. See .env.telegram-watcher.example.",
    )
    parser.add_argument("--once", action="store_true", help="poll one time and exit (for cron and tests)")
    parser.add_argument("--dry-run", action="store_true", help="print the messages instead of sending them; never writes the state file; needs no Telegram settings")
    parser.add_argument("--from-start", action="store_true", help="on the first run (no state file), alert on existing anomalous events instead of starting from the newest")
    parser.add_argument("--env-file", default=None, help=f"KEY=VALUE file to read (default: ./{DEFAULT_ENV_FILE} if present)")
    parser.add_argument("--base-url", default=None, help=f"NonceGate address (default {DEFAULT_BASE_URL})")
    parser.add_argument("--allow-remote", action="store_true", help="allow a non-loopback NonceGate address (the API token will be sent there)")
    parser.add_argument("--state-file", default=None, help=f"cursor file (default {DEFAULT_STATE_FILE})")
    parser.add_argument("--interval", type=float, default=None, help=f"seconds between polls (default {DEFAULT_INTERVAL_S:g})")
    parser.add_argument("--max-alerts", type=int, default=None, help=f"individual messages per poll before the rest are summarised (default {DEFAULT_MAX_ALERTS})")
    parser.add_argument("-v", "--verbose", action="store_true", help="log at debug level")
    return parser


def main(
    argv: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
    *,
    fetch: Fetch | None = None,
    transport: Transport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    stop: threading.Event | None = None,
) -> int:
    """Exit codes: 0 ok, 1 a poll failed (``--once``) or a fatal error stopped the loop, 2 configuration error."""
    args = build_parser().parse_args(argv)
    env: dict[str, str] = dict(os.environ if environ is None else environ)
    env_file = args.env_file or (DEFAULT_ENV_FILE if environ is None else None)
    if env_file:
        load_env_file(env_file, env)

    try:
        config = load_config(args, env, need_telegram=not args.dry_run)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    handler.addFilter(_ScrubFilter([config.bot_token, config.api_token]))
    log.handlers[:] = [handler]
    log.setLevel(logging.DEBUG if args.verbose else logging.INFO)
    log.propagate = False

    ledger = LedgerClient(fetch or _http_fetch(config.base_url, config.api_token, 10.0))
    notifier: Notifier = PrintNotifier() if args.dry_run else TelegramClient(config.bot_token, config.chat_id, transport=transport)
    state = StateFile(config.state_file)
    try:
        # A dry run starts from the beginning when there is no state yet (otherwise it would have nothing to show).
        watcher = Watcher(
            ledger, notifier, state,
            max_alerts=config.max_alerts, from_start=args.from_start or (args.dry_run and state.load() is None),
            persist=not args.dry_run, sleep=sleep,
        )  # fmt: skip
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    stop = stop or threading.Event()
    previous: dict[int, Any] = {}
    if not args.once and threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, lambda *_: stop.set())
    try:
        return _run(watcher, config, once=args.once, stop=stop)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _run(watcher: Watcher, config: Config, *, once: bool, stop: threading.Event) -> int:
    failures = 0
    while True:
        try:
            result = watcher.poll_once()
        except ConfigError as exc:  # unreadable or corrupt state file
            print(f"configuration error: {exc}", file=sys.stderr)
            return 2
        if result.ok:
            failures = 0
            if result.alerts_sent or result.overflow:
                log.info("sent %d alert(s)%s", result.alerts_sent, f" and a summary of {result.overflow} more" if result.overflow else "")
        else:
            failures += 1
            log.error("poll failed: %s", result.error)
            if result.fatal:
                log.error("this will not fix itself (check the tokens and the chat id); stopping")
                return 1
        if once:
            return 0 if result.ok else 1
        wait = config.interval_s if result.ok else min(max(config.interval_s * 2**failures, result.retry_after or 0.0), _MAX_BACKOFF_S)
        if stop.wait(wait):
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
