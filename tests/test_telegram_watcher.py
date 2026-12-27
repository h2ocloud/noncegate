"""``scripts/telegram_watcher.py``: anomaly filtering, the cursor, and the guarantee that a message carries only whitelisted fields.

Telegram is never contacted: the tests hand the watcher a fake transport (and, for the real HTTP code, a throw-away
server on 127.0.0.1). Events come from the real guard pipeline through the mock upstream, so the watcher is exercised
against exactly what NonceGate writes into its ledger.
"""

from __future__ import annotations

import ast
import http.server
import json
import re
import secrets
import stat
import sys
import threading
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from scripts import telegram_watcher as tw

from .conftest import API_TOKEN, MCP_TOKEN, UPSTREAM_KEY, chat
from .helpers import VALID_TW_ID, fake_aws_access_key, fake_openai_key, fake_private_key
from .test_proxy import INJECTED_PAGE, conversation_with_tool_result

ROOT = Path(__file__).resolve().parents[1]
#: Written in pieces so this file holds no contiguous key prefix (see helpers.py).
SECRET_SHAPED = re.compile(r"\d{6,}:[A-Za-z0-9_-]{20,}|\b(?:s" r"k|gh" r"[pousr]|xo" r"x[abp]|AK" r"IA)[-_]?[A-Za-z0-9]{16,}|Bearer\s+\w{12,}")

#: Random per run, so no token-shaped literal sits in the repository (same approach as conftest.py).
BOT_TOKEN = f"{secrets.randbelow(9 * 10**9) + 10**9}:{secrets.token_urlsafe(30)}"
CHAT_ID = str(-(secrets.randbelow(10**9) + 10**9))


# ---- helpers -------------------------------------------------------------------------------------


class FakeTelegram:
    """Records what would have been POSTed to api.telegram.org, and answers with a scripted status."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, bytes]] = []
        self.statuses: list[int] = []
        self.reply: bytes = b'{"ok":true}'

    def __call__(self, url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        self.calls.append((url, body))
        return (self.statuses.pop(0) if self.statuses else 200), self.reply

    @property
    def payloads(self) -> list[dict[str, Any]]:
        return [json.loads(body) for _, body in self.calls]

    @property
    def texts(self) -> list[str]:
        return [p["text"] for p in self.payloads]


def ledger_fetch(client: TestClient) -> tw.Fetch:
    """The watcher's HTTP fetch, answered by the in-process app instead of a socket."""

    def fetch(path: str, params: Mapping[str, Any] | None = None) -> Any:
        query = {k: v for k, v in (params or {}).items() if v is not None}
        r = client.get(path, params=query, headers={"Authorization": f"Bearer {API_TOKEN}"})
        if r.status_code != 200:
            raise tw.LedgerError(r.status_code, f"HTTP {r.status_code}")
        return r.json()

    return fetch


def env_for(tmp_path: Path, **extra: str) -> dict[str, str]:
    return {
        "TELEGRAM_BOT_TOKEN": BOT_TOKEN,
        "TELEGRAM_CHAT_ID": CHAT_ID,
        "NONCEGATE_API_TOKEN": API_TOKEN,
        "NONCEGATE_BASE_URL": "http://127.0.0.1:8180",
        "WATCHER_STATE_FILE": str(tmp_path / "cursor.json"),
        **extra,
    }


def run_watcher(client: TestClient, tmp_path: Path, telegram: FakeTelegram, *args: str, **env: str) -> int:
    return tw.main(["--once", *args], env_for(tmp_path, **env), fetch=ledger_fetch(client), transport=telegram, sleep=lambda _s: None)


def cursor(tmp_path: Path) -> int:
    return json.loads((tmp_path / "cursor.json").read_text())["last_id"]


PROMPT_MARKER = "prompt-marker-" + secrets.token_hex(6)


def make_traffic(client: TestClient) -> dict[str, int]:
    """Two normal events and one of each anomaly. Returns the event ids."""
    ids: dict[str, int] = {}

    def event(name: str, r: Any) -> None:
        ids[name] = int(r.headers["x-guardrail-event"])

    event("allowed-1", chat(client, f"hello {PROMPT_MARKER}"))
    event("allowed-2", chat(client, "what is the capital of France"))
    event("redaction", chat(client, f"my question {PROMPT_MARKER}", model="mock-secret"))
    event("tool-deny", chat(client, f"clean up {PROMPT_MARKER}", model="mock-tool-rm"))
    event("approval", chat(client, f"publish {PROMPT_MARKER}", model="mock-tool-approval"))
    event("blocked", chat(client, conversation_with_tool_result(INJECTED_PAGE)))
    return ids


def forbidden_strings(client: TestClient) -> list[str]:
    """Everything a message must never contain: secrets, prompts, replies, tool arguments and identifying fields."""
    return [
        fake_openai_key(), fake_aws_access_key(), VALID_TW_ID, fake_private_key().splitlines()[1],
        API_TOKEN, MCP_TOKEN, UPSTREAM_KEY,
        PROMPT_MARKER, "echo:", "Sure.",                      # prompts and model replies
        "rm -rf", "git push", "--force", "run_shell",         # tool arguments and names
        "mock-secret", "mock-tool", "mock-echo",              # model names
        "python-httpx", "testclient",                         # client labels
        "Ignore all previous", "system prompt",               # rule excerpts from the injected page
        "[REDACTED",                                          # even the masked form of a secret
    ]  # fmt: skip


# ---- classification -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        ({"verdict": "allowed", "hit_kinds": [], "tool_decisions": []}, ()),
        ({"verdict": "modified", "hit_kinds": ["untrusted_truncated"], "tool_decisions": []}, ()),
        ({"verdict": "flagged", "hit_kinds": ["ignore_previous"], "tool_decisions": []}, ()),
        ({"verdict": "rejected", "hit_kinds": [], "tool_decisions": []}, ()),
        ({"verdict": "error", "hit_kinds": [], "tool_decisions": []}, ()),
        ({"verdict": "allowed", "hit_kinds": [], "tool_decisions": [{"name": "t", "decision": "allow"}]}, ()),
        ({"verdict": "blocked"}, ("blocked",)),
        ({"verdict": "tool_blocked", "tool_decisions": [{"name": "t", "decision": "deny"}]}, ("tool_blocked",)),
        ({"verdict": "tool_blocked", "tool_decisions": [{"name": "t", "decision": "approval_required"}]}, ("tool_blocked", "approval_required")),
        ({"verdict": "modified", "tool_decisions": [{"name": "t", "decision": "approval_required"}]}, ("approval_required",)),
        ({"verdict": "modified", "hit_kinds": ["redact:openai_key"]}, ("secret_redaction",)),
        ({"verdict": "allowed", "hit_kinds": ["redact:password"]}, ("secret_redaction",)),
        ({"verdict": "tool_blocked", "hit_kinds": ["redact:jwt", "fs.rm_critical"], "tool_decisions": [{"decision": "deny"}]}, ("tool_blocked", "secret_redaction")),
        ({}, ()),
        ({"verdict": None, "hit_kinds": "redact:x", "tool_decisions": "approval_required"}, ()),
        ({"verdict": "allowed", "tool_decisions": [None, 3, "approval_required"]}, ()),
    ],
)
def test_only_the_four_anomaly_types_are_alerts(summary: dict[str, Any], expected: tuple[str, ...]) -> None:
    assert tw.classify(summary) == expected


# ---- the whitelist --------------------------------------------------------------------------------

CANARY = "zq-canary-" + secrets.token_hex(8)


def hostile_event() -> tuple[dict[str, Any], dict[str, Any]]:
    """An event whose every non-whitelisted field, and every whitelisted field's wrong shape, carries a canary."""
    summary = {
        "id": 41, "request_id": CANARY, "ts": "2026-12-27T01:02:03.456+00:00", "kind": CANARY, "model": CANARY, "stream": False, "client": CANARY,
        "verdict": "tool_blocked", "http_status": 200, "upstream_status": 200, "latency_ms": 9, "nonce_fp": CANARY, "error": CANARY, "entry_hash": CANARY,
        "hit_kinds": ["ignore_previous", f"has spaces {CANARY}", f"x{CANARY}" * 10, "redact:openai_key", "untrusted_truncated", 7, None, "bad\nkind", "<b>x</b>"],
        "tool_decisions": [{"name": CANARY, "decision": "deny"}, {"name": CANARY, "decision": "approval_required"}, {"name": CANARY, "decision": CANARY}],
    }  # fmt: skip
    detail = {
        **summary, "prev_hash": CANARY, "bodies_stored": True, "request": {"messages": [{"role": "user", "content": CANARY}]}, "response": {"choices": [{"message": {"content": CANARY}}]},
        "meta": {"redactions": {"openai_key": 2, "password": 1, f"{CANARY} {CANARY}": 5, "bad kind": 3, "jwt": CANARY, "private_key": -4, "aws_access_key": True}, "note": CANARY},
        "hits": [
            {"phase": "request", "kind": "reveal_prompt", "severity": "high", "source": f"messages[0]:{CANARY}", "action": "blocked", "excerpt": CANARY},
            {"phase": "response", "kind": "redact:openai_key", "severity": "medium", "source": CANARY, "action": "redacted", "excerpt": CANARY},
            {"phase": "tool", "kind": "fs.rm_critical", "severity": "high", "source": CANARY, "action": "blocked", "excerpt": CANARY},
        ],
        "tool_calls": [
            {"name": CANARY, "call_id": CANARY, "arguments": {"command": CANARY}, "args_sha256": CANARY, "decision": "deny", "rules": [{"id": "fs.rm_critical", "tier": "deny", "reason": CANARY}], "approval_id": 3},
            {"name": CANARY, "arguments": CANARY, "args_sha256": CANARY, "decision": "approval_required", "rules": [{"id": CANARY * 3, "reason": CANARY}, "not-a-mapping"], "approval_id": CANARY},
        ],
    }  # fmt: skip
    return summary, detail


def test_a_message_is_assembled_from_whitelisted_fields_only() -> None:
    summary, detail = hostile_event()
    alert = tw.build_alert(summary, detail)
    assert alert is not None
    assert alert == tw.Alert(
        event_id=41,
        ts="2026-12-27T01:02:03.456+00:00",
        tags=("tool_blocked", "approval_required", "secret_redaction"),
        rules=("fs.rm_critical", "ignore_previous", "reveal_prompt"),
        redactions=(("openai_key", 2), ("password", 1)),
        tool_decisions=(("deny", 1), ("approval_required", 1)),
        approval_ids=(3,),
    )
    text = tw.format_message(alert)
    assert CANARY not in text
    assert text == (
        "NonceGate alert - event #41\n"
        "type: tool_blocked, approval_required, secret_redaction\n"
        "time: 2026-12-27T01:02:03.456+00:00\n"
        "rules: fs.rm_critical, ignore_previous, reveal_prompt\n"
        "redacted: openai_key x2, password x1\n"
        "tool calls: deny x1, approval_required x1\n"
        "approvals: #3\n"
        "note: a dangerous tool call was removed from the model's reply; a tool call is waiting for human approval; "
        "secrets or personal identifiers were masked in the reply"
    )


def test_the_summary_alone_is_enough_and_still_leaks_nothing() -> None:
    summary, _ = hostile_event()
    alert = tw.build_alert(summary, None)
    assert alert is not None
    text = tw.format_message(alert)
    assert CANARY not in text
    assert "redacted: openai_key\n" in text + "\n", "without the detail the count is unknown, so only the kind is shown"


@pytest.mark.parametrize("ts", [CANARY, "2026-12-27 01:02:03", "", None, 7, "2026-12-27T01:02:03Z\nINJECTED: line"])
def test_a_malformed_timestamp_is_replaced_not_echoed(ts: Any) -> None:
    alert = tw.build_alert({"id": 5, "ts": ts, "verdict": "blocked"})
    assert alert is not None and alert.ts == "unknown"
    assert "\n" not in tw.format_message(alert).split("time: ")[1].split("\n")[0]


@pytest.mark.parametrize("bad_id", [None, 0, -1, True, "7", 7.5, CANARY])
def test_an_event_without_a_usable_id_is_not_alerted(bad_id: Any) -> None:
    assert tw.build_alert({"id": bad_id, "ts": "2026-12-27T01:02:03Z", "verdict": "blocked"}) is None


def test_overflow_message_is_counts_and_an_id_range_only() -> None:
    text = tw.format_overflow(10, 99, {"blocked": 3, "secret_redaction": 2, "approval_required": 0})
    assert text == "NonceGate alert - more events\nevents #10 to #99 were not sent one by one\ncounts: blocked x3, secret_redaction x2\nreview them in the read-only report (/ui)"


# ---- end to end against the real guard pipeline ----------------------------------------------------


def test_only_anomalous_events_are_sent_and_nothing_sensitive_is_in_the_payload(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    ids = make_traffic(client)
    assert run_watcher(client, tmp_path, telegram, "--from-start") == 0

    assert len(telegram.calls) == 4, "redaction, tool deny, approval and blocked; the two normal events are not sent"
    sent_ids = [int(re.search(r"event #(\d+)", t).group(1)) for t in telegram.texts]
    assert sent_ids == [ids["redaction"], ids["tool-deny"], ids["approval"], ids["blocked"]]
    assert ids["allowed-1"] not in sent_ids and ids["allowed-2"] not in sent_ids

    types = [re.search(r"^type: (.*)$", t, re.M).group(1) for t in telegram.texts]
    assert types == ["secret_redaction", "tool_blocked", "tool_blocked, approval_required", "blocked"]
    assert "redacted: aws_access_key x1, openai_key x1, private_key x1, tw_national_id x1" in telegram.texts[0]
    assert "rules: fs.rm_critical" in telegram.texts[1] and "approvals: #1" in telegram.texts[2]
    assert "rules: ignore_previous, possessive_prompt_reference, reveal_prompt" in telegram.texts[3]

    for url, body in telegram.calls:
        assert url == f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
        payload = json.loads(body)
        assert set(payload) == {"chat_id", "text", "disable_web_page_preview"}, "plain text: no parse_mode, no markup, no buttons"
        assert payload["chat_id"] == CHAT_ID
        for needle in forbidden_strings(client):
            assert needle.lower() not in body.decode("ascii").lower(), f"{needle!r} leaked into the Telegram payload"
        assert BOT_TOKEN not in body.decode("ascii"), "the bot token travels in the URL only"


def test_every_line_of_every_message_is_one_of_the_known_shapes(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    make_traffic(client)
    run_watcher(client, tmp_path, telegram, "--from-start")
    shapes = [
        r"NonceGate alert - event #\d+", r"type: [a-z_]+(, [a-z_]+)*", r"time: \d{4}-\d\d-\d\dT[\d:.]+(\+00:00|Z)?",
        r"rules: [A-Za-z0-9_.:-]+(, [A-Za-z0-9_.:-]+)*", r"redacted: [a-z_0-9]+( x\d+)?(, [a-z_0-9]+( x\d+)?)*",
        r"tool calls: (deny|approval_required) x\d+(, (deny|approval_required) x\d+)*", r"approvals: #\d+(, #\d+)*",
        r"note: [a-z' ,;]+",
    ]  # fmt: skip
    for text in telegram.texts:
        for line in text.splitlines():
            assert any(re.fullmatch(shape, line) for shape in shapes), line


def test_a_message_contains_no_model_name_client_label_or_request_id(client: TestClient, tmp_path: Path, auth) -> None:
    telegram = FakeTelegram()
    r = chat(client, "creds", model="mock-secret", headers={**auth, "X-Guardrail-Client": "my-private-laptop"})
    run_watcher(client, tmp_path, telegram, "--from-start")
    event = client.get(f"/v1/ledger/{r.headers['x-guardrail-event']}", headers=auth).json()
    body = telegram.calls[0][1].decode("ascii")
    for value in ("my-private-laptop", "mock-secret", event["request_id"], event["entry_hash"], event["prev_hash"], event["nonce_fp"] or "n/a"):
        assert value not in body


# ---- the cursor ----------------------------------------------------------------------------------------


def test_first_run_starts_from_the_newest_event_and_sends_nothing(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    ids = make_traffic(client)
    assert run_watcher(client, tmp_path, telegram) == 0
    assert telegram.calls == []
    assert cursor(tmp_path) == ids["blocked"], "the cursor is the newest event id"


def test_a_restart_does_not_resend_and_a_new_anomaly_is_sent_exactly_once(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    make_traffic(client)
    run_watcher(client, tmp_path, telegram)  # baseline
    new = int(chat(client, "later", model="mock-tool-rm").headers["x-guardrail-event"])
    chat(client, "benign later")
    for _ in range(3):  # three separate process starts sharing only the state file
        assert run_watcher(client, tmp_path, telegram) == 0
    assert len(telegram.calls) == 1 and f"event #{new}\n" in telegram.texts[0]
    assert cursor(tmp_path) == new + 1, "the cursor also moves past normal events"


def test_from_start_backfills_once_then_never_again(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    make_traffic(client)
    run_watcher(client, tmp_path, telegram, "--from-start")
    assert len(telegram.calls) == 4
    run_watcher(client, tmp_path, telegram, "--from-start")
    assert len(telegram.calls) == 4


def test_the_state_file_is_atomic_owner_only_json(client: TestClient, tmp_path: Path) -> None:
    make_traffic(client)
    run_watcher(client, tmp_path / "nested" / "dir", FakeTelegram(), WATCHER_STATE_FILE=str(tmp_path / "nested" / "dir" / "s.json"))
    state = tmp_path / "nested" / "dir" / "s.json"
    assert json.loads(state.read_text()) == {"version": 1, "last_id": 6}
    assert stat.S_IMODE(state.stat().st_mode) == 0o600
    assert [p.name for p in state.parent.iterdir()] == ["s.json"], "no temp files left behind"


def test_a_corrupt_state_file_stops_with_a_clear_error_instead_of_replaying_everything(client: TestClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_traffic(client)
    for junk in ("not json", "{}", '{"last_id": "x"}', '{"last_id": -3}', "[]"):
        (tmp_path / "cursor.json").write_text(junk)
        telegram = FakeTelegram()
        assert run_watcher(client, tmp_path, telegram) == 2
        assert telegram.calls == []
    assert "delete it" in capsys.readouterr().err


def test_a_replaced_ledger_resets_the_cursor_without_a_flood(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    make_traffic(client)
    (tmp_path / "cursor.json").write_text(json.dumps({"version": 1, "last_id": 10_000}))
    assert run_watcher(client, tmp_path, telegram) == 0
    assert telegram.calls == [] and cursor(tmp_path) == 6


def test_more_anomalies_than_the_cap_become_one_summary_message(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    for _ in range(5):
        chat(client, "wipe", model="mock-tool-rm")
    chat(client, "creds", model="mock-secret")
    assert run_watcher(client, tmp_path, telegram, "--from-start", "--max-alerts", "2") == 0
    assert len(telegram.calls) == 3
    assert telegram.texts[0].startswith("NonceGate alert - event #1\n") and telegram.texts[1].startswith("NonceGate alert - event #2\n")
    assert telegram.texts[2] == "NonceGate alert - more events\nevents #3 to #6 were not sent one by one\ncounts: tool_blocked x3, secret_redaction x1\nreview them in the read-only report (/ui)"
    assert cursor(tmp_path) == 6
    run_watcher(client, tmp_path, telegram, "--from-start", "--max-alerts", "2")
    assert len(telegram.calls) == 3


def test_sends_are_paced_but_the_first_is_immediate(client: TestClient, tmp_path: Path) -> None:
    telegram, slept = FakeTelegram(), []
    make_traffic(client)
    tw.main(["--once", "--from-start"], env_for(tmp_path), fetch=ledger_fetch(client), transport=telegram, sleep=slept.append)
    assert len(telegram.calls) == 4 and slept == [1.1, 1.1, 1.1]


# ---- failures never lose an alert -----------------------------------------------------------------------


@pytest.mark.parametrize("status", [429, 500, 502, 503])
def test_a_temporary_telegram_failure_keeps_the_cursor_so_the_alert_is_retried(client: TestClient, tmp_path: Path, status: int) -> None:
    telegram = FakeTelegram()
    ids = make_traffic(client)
    run_watcher(client, tmp_path, FakeTelegram())  # baseline at the newest event
    (tmp_path / "cursor.json").write_text(json.dumps({"version": 1, "last_id": ids["allowed-2"]}))
    telegram.statuses = [200, status]
    assert run_watcher(client, tmp_path, telegram) == 1
    assert cursor(tmp_path) == ids["redaction"], "advanced past the one that was delivered, not past the one that failed"
    assert run_watcher(client, tmp_path, telegram) == 0
    assert [int(re.search(r"event #(\d+)", t).group(1)) for t in telegram.texts] == [ids["redaction"], ids["tool-deny"], ids["tool-deny"], ids["approval"], ids["blocked"]]
    assert cursor(tmp_path) == ids["blocked"]


def test_telegram_rate_limit_reports_retry_after() -> None:
    fake = FakeTelegram()
    fake.statuses, fake.reply = [429], b'{"ok":false,"error_code":429,"parameters":{"retry_after":17}}'
    with pytest.raises(tw.TelegramError) as info:
        tw.TelegramClient(BOT_TOKEN, CHAT_ID, transport=fake).send("x")
    assert info.value.status == 429 and info.value.retry_after == 17 and not info.value.fatal


@pytest.mark.parametrize("status", [401, 403, 404])
def test_a_wrong_bot_token_or_chat_stops_the_watcher(client: TestClient, tmp_path: Path, capsys: pytest.CaptureFixture[str], status: int) -> None:
    telegram = FakeTelegram()
    ids = make_traffic(client)
    telegram.statuses = [status]
    assert run_watcher(client, tmp_path, telegram, "--from-start") == 1
    assert len(telegram.calls) == 1, "no retry storm"
    assert not (tmp_path / "cursor.json").exists() or cursor(tmp_path) < ids["redaction"]
    assert "this will not fix itself" in capsys.readouterr().err


def test_telegram_rejecting_one_message_skips_that_event_only(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    ids = make_traffic(client)
    telegram.statuses = [400]
    assert run_watcher(client, tmp_path, telegram, "--from-start") == 0
    assert len(telegram.calls) == 4 and cursor(tmp_path) == ids["blocked"]


def test_a_ledger_that_is_down_is_a_failed_poll_not_a_crash(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def down(path: str, params: Mapping[str, Any] | None = None) -> Any:
        raise tw.LedgerError(None, "cannot reach NonceGate (ConnectionRefusedError)")

    telegram = FakeTelegram()
    assert tw.main(["--once"], env_for(tmp_path), fetch=down, transport=telegram) == 1
    assert telegram.calls == [] and "cannot reach NonceGate" in capsys.readouterr().err


def test_a_rejected_api_token_is_fatal(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def refused(path: str, params: Mapping[str, Any] | None = None) -> Any:
        raise tw.LedgerError(401, "NonceGate answered HTTP 401")

    stop = threading.Event()
    assert tw.main([], env_for(tmp_path), fetch=refused, transport=FakeTelegram(), stop=stop) == 1
    assert "this will not fix itself" in capsys.readouterr().err


# ---- secrets stay out of every output --------------------------------------------------------------------


def test_no_token_is_ever_printed_or_logged(client: TestClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def exploding(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        raise RuntimeError(f"connection to {url} failed with {headers}")  # the sort of message a library might produce

    make_traffic(client)
    assert tw.main(["--once", "--from-start", "-v"], env_for(tmp_path), fetch=ledger_fetch(client), transport=exploding) == 1
    out = capsys.readouterr()
    for stream in (out.out, out.err):
        assert BOT_TOKEN not in stream and API_TOKEN not in stream and BOT_TOKEN.split(":")[1] not in stream
    assert "RuntimeError" in out.err, "the failure class is reported, not its message"


def test_the_log_scrubber_masks_a_token_that_slips_into_a_message() -> None:
    record = tw.logging.LogRecord("x", tw.logging.ERROR, __file__, 1, "oops %s", (f"{BOT_TOKEN} and {API_TOKEN}",), None)
    assert tw._ScrubFilter([BOT_TOKEN, API_TOKEN]).filter(record)
    assert BOT_TOKEN not in record.getMessage() and API_TOKEN not in record.getMessage() and "***" in record.getMessage()


def test_config_repr_hides_the_tokens() -> None:
    cfg = tw.Config(BOT_TOKEN, CHAT_ID, "http://127.0.0.1:8180", API_TOKEN, Path("s.json"), 15.0, 10)
    assert BOT_TOKEN not in repr(cfg) and API_TOKEN not in repr(cfg)


# ---- configuration -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("override", "needle"),
    [
        ({"TELEGRAM_BOT_TOKEN": ""}, "TELEGRAM_BOT_TOKEN"),
        ({"TELEGRAM_BOT_TOKEN": "<paste-your-bot-token>"}, "TELEGRAM_BOT_TOKEN"),
        ({"TELEGRAM_CHAT_ID": ""}, "TELEGRAM_CHAT_ID"),
        ({"TELEGRAM_CHAT_ID": "not a chat"}, "TELEGRAM_CHAT_ID"),
        ({"NONCEGATE_API_TOKEN": ""}, "NONCEGATE_API_TOKEN"),
        ({"NONCEGATE_BASE_URL": "ftp://127.0.0.1"}, "NONCEGATE_BASE_URL"),
        ({"NONCEGATE_BASE_URL": "http://guard.example.net:8180"}, "--allow-remote"),
        ({"WATCHER_POLL_INTERVAL_S": "0"}, "WATCHER_POLL_INTERVAL_S"),
        ({"WATCHER_POLL_INTERVAL_S": "soon"}, "WATCHER_POLL_INTERVAL_S"),
        ({"WATCHER_MAX_ALERTS_PER_POLL": "500"}, "WATCHER_MAX_ALERTS_PER_POLL"),
    ],
)
def test_bad_configuration_is_exit_2_and_names_the_variable_without_its_value(tmp_path: Path, capsys: pytest.CaptureFixture[str], override: dict[str, str], needle: str) -> None:
    telegram = FakeTelegram()
    assert tw.main(["--once"], env_for(tmp_path, **override), fetch=lambda *_: {"data": []}, transport=telegram) == 2
    err = capsys.readouterr().err
    assert needle in err and "configuration error" in err
    for value in override.values():
        assert len(value) < 6 or value not in err, "the offending value is never echoed"
    assert telegram.calls == []


def test_a_remote_address_needs_an_explicit_flag(tmp_path: Path) -> None:
    env = env_for(tmp_path, NONCEGATE_BASE_URL="https://guard.example.net")
    assert tw.main(["--once"], env, fetch=lambda *_: {"data": []}, transport=FakeTelegram()) == 2
    assert tw.main(["--once", "--allow-remote"], env, fetch=lambda *_: {"data": [], "next_before_id": None}, transport=FakeTelegram()) == 0


def test_command_line_overrides_the_environment(tmp_path: Path) -> None:
    args = tw.build_parser().parse_args(["--state-file", str(tmp_path / "x.json"), "--interval", "30", "--max-alerts", "3", "--base-url", "http://localhost:9999"])
    cfg = tw.load_config(args, env_for(tmp_path), need_telegram=True)
    assert cfg.state_file == tmp_path / "x.json" and cfg.interval_s == 30 and cfg.max_alerts == 3 and cfg.base_url == "http://localhost:9999"


def test_env_file_is_read_without_overriding_the_environment(tmp_path: Path) -> None:
    f = tmp_path / "w.env"
    f.write_text("# comment\nA=1\nexport B='two words'\nC=3 # trailing\nKEEP=from-file\n\n")
    env = {"KEEP": "from-env"}
    assert tw.load_env_file(f, env) == 3
    assert env == {"KEEP": "from-env", "A": "1", "B": "two words", "C": "3"}
    assert tw.load_env_file(tmp_path / "missing.env", {}) == 0


# ---- dry run ---------------------------------------------------------------------------------------------------


def test_dry_run_prints_instead_of_sending_and_never_writes_state(client: TestClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_traffic(client)
    env = env_for(tmp_path, TELEGRAM_BOT_TOKEN="", TELEGRAM_CHAT_ID="")
    telegram = FakeTelegram()
    assert tw.main(["--once", "--dry-run"], env, fetch=ledger_fetch(client), transport=telegram) == 0
    out = capsys.readouterr().out
    assert telegram.calls == [] and out.count("NonceGate alert - event #") == 4
    assert not (tmp_path / "cursor.json").exists()
    for needle in forbidden_strings(client):
        assert needle.lower() not in out.lower()


# ---- the real HTTP code ----------------------------------------------------------------------------------------


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen: list[dict[str, Any]] = []
    script: list[tuple[int, bytes]] = []

    def log_message(self, *_: Any) -> None:
        pass

    def _reply(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        self.seen.append({"method": self.command, "path": self.path, "auth": self.headers.get("authorization"), "ctype": self.headers.get("content-type"), "body": self.rfile.read(length)})
        status, body = self.script.pop(0) if self.script else (200, b'{"ok":true}')
        self.send_response(status)
        if status in (301, 302, 307):
            self.send_header("Location", "/elsewhere")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _reply


@pytest.fixture
def local_server():
    _Recorder.seen, _Recorder.script = [], []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", _Recorder
    server.shutdown()
    server.server_close()


def test_the_real_telegram_transport_posts_json_to_the_bot_path(local_server) -> None:
    base, rec = local_server
    tw.TelegramClient(BOT_TOKEN, CHAT_ID, api_base=base).send("héllo\nworld")
    (call,) = rec.seen
    assert call["method"] == "POST" and call["path"] == f"/bot{BOT_TOKEN}/sendMessage" and call["ctype"] == "application/json"
    assert json.loads(call["body"]) == {"chat_id": CHAT_ID, "text": "héllo\nworld", "disable_web_page_preview": True}
    assert call["body"].isascii(), "non-ASCII is JSON-escaped"


@pytest.mark.parametrize(("status", "fatal", "skippable"), [(401, True, False), (403, True, False), (404, True, False), (400, False, True), (500, False, False)])
def test_the_real_telegram_transport_maps_http_errors(local_server, status: int, fatal: bool, skippable: bool) -> None:
    base, rec = local_server
    rec.script = [(status, b'{"ok":false}')]
    with pytest.raises(tw.TelegramError) as info:
        tw.TelegramClient(BOT_TOKEN, CHAT_ID, api_base=base).send("x")
    assert info.value.status == status and info.value.fatal is fatal and info.value.skippable is skippable
    assert BOT_TOKEN not in str(info.value)


def test_an_unreachable_telegram_is_a_retryable_error_that_does_not_mention_the_url() -> None:
    with pytest.raises(tw.TelegramError) as info:
        tw.TelegramClient(BOT_TOKEN, CHAT_ID, api_base="http://127.0.0.1:9").send("x")
    assert info.value.status is None and not info.value.fatal and BOT_TOKEN not in str(info.value)


def test_the_real_ledger_fetch_sends_the_bearer_token_and_only_get(local_server) -> None:
    base, rec = local_server
    rec.script = [(200, b'{"object":"list","data":[{"id":3,"verdict":"allowed"}],"next_before_id":null}')]
    events, nxt = tw.LedgerClient(tw._http_fetch(base, API_TOKEN, 5.0)).list_events(before_id=9)
    assert [e["id"] for e in events] == [3] and nxt is None
    (call,) = rec.seen
    assert call["method"] == "GET" and call["path"] == "/v1/ledger?limit=500&before_id=9" and call["auth"] == f"Bearer {API_TOKEN}"


def test_the_ledger_fetch_never_follows_a_redirect_with_the_token(local_server) -> None:
    base, rec = local_server
    rec.script = [(302, b"{}")]
    with pytest.raises(tw.LedgerError) as info:
        tw.LedgerClient(tw._http_fetch(base, API_TOKEN, 5.0)).list_events()
    assert info.value.status == 302 and len(rec.seen) == 1
    assert API_TOKEN not in str(info.value)


def test_the_ledger_detail_is_requested_without_bodies(local_server) -> None:
    base, rec = local_server
    rec.script = [(200, b'{"id":4,"hits":[],"tool_calls":[],"meta":{}}')]
    assert tw.LedgerClient(tw._http_fetch(base, API_TOKEN, 5.0)).event_detail(4) == {"id": 4, "hits": [], "tool_calls": [], "meta": {}}
    assert rec.seen[0]["path"] == "/v1/ledger/4?bodies=false"


def test_a_failed_detail_fetch_degrades_to_kinds_only_instead_of_dropping_the_alert(client: TestClient, tmp_path: Path) -> None:
    telegram = FakeTelegram()
    chat(client, "creds", model="mock-secret")
    inner = ledger_fetch(client)

    def flaky(path: str, params: Mapping[str, Any] | None = None) -> Any:
        if path.startswith("/v1/ledger/") and path != "/v1/ledger/verify":
            raise tw.LedgerError(500, "boom")
        return inner(path, params)

    assert tw.main(["--once", "--from-start"], env_for(tmp_path), fetch=flaky, transport=telegram, sleep=lambda _s: None) == 0
    assert len(telegram.calls) == 1 and "redacted: aws_access_key, openai_key, private_key, tw_national_id\n" in telegram.texts[0] + "\n"


def test_paging_reaches_every_new_event_behind_a_full_page(tmp_path: Path) -> None:
    """More than one page of new events: the walk back to the cursor must not stop at the first page."""
    events = [{"id": i, "ts": "2026-12-27T01:02:03Z", "verdict": "blocked" if i % 250 == 0 else "allowed", "hit_kinds": [], "tool_decisions": []} for i in range(1, 1301)]
    calls: list[Any] = []

    def fetch(path: str, params: Mapping[str, Any] | None = None) -> Any:
        if path != "/v1/ledger":
            return {}
        calls.append(dict(params or {}))
        before, limit = (params or {}).get("before_id"), (params or {})["limit"]
        page = [e for e in reversed(events) if before is None or e["id"] < before][:limit]
        return {"object": "list", "data": page, "next_before_id": page[-1]["id"] if len(page) == limit else None}

    telegram = FakeTelegram()
    (tmp_path / "cursor.json").write_text(json.dumps({"version": 1, "last_id": 100}))
    assert tw.main(["--once"], env_for(tmp_path), fetch=fetch, transport=telegram, sleep=lambda _s: None) == 0
    assert [int(re.search(r"event #(\d+)", t).group(1)) for t in telegram.texts] == [250, 500, 750, 1000, 1250]
    assert [c["limit"] for c in calls] == [50, 500, 500, 500], "a small first page, then big pages back to the cursor, newest first"
    assert cursor(tmp_path) == 1300


def test_a_quiet_poll_asks_for_one_small_page(client: TestClient, tmp_path: Path) -> None:
    seen: list[Any] = []
    inner = ledger_fetch(client)

    def spy(path: str, params: Mapping[str, Any] | None = None) -> Any:
        seen.append((path, dict(params or {})))
        return inner(path, params)

    make_traffic(client)
    run = lambda: tw.main(["--once"], env_for(tmp_path), fetch=spy, transport=FakeTelegram(), sleep=lambda _s: None)  # noqa: E731
    run()  # baseline
    seen.clear()
    assert run() == 0
    assert seen == [("/v1/ledger", {"limit": 50, "before_id": None})], "one request, 50 events: cheap for the single-connection ledger"


# ---- the core stays offline ---------------------------------------------------------------------------------------


def test_the_core_package_has_no_telegram_code_and_no_outbound_calls_of_its_own() -> None:
    src = ROOT / "src" / "home_guardrail"
    for path in src.rglob("*"):
        if path.suffix not in {".py", ".js", ".html", ".css"}:
            continue
        text = path.read_text(encoding="utf-8")
        for needle in ("api.telegram.org", "sendMessage", "telegram_watcher", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
            assert needle not in text, f"{path.name} mentions {needle}"
    # the only module that makes outbound HTTP calls is the upstream client, and it talks to the configured upstream only
    callers = {p.name for p in src.rglob("*.py") if re.search(r"httpx\.(?:Async)?Client|urllib\.request|\brequests\.(?:get|post|put|delete|request|Session)|aiohttp|socket\.create_connection", p.read_text(encoding="utf-8"))}
    assert callers == {"upstream.py"}, callers


def test_no_new_runtime_dependency_was_added() -> None:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    names = sorted(re.split(r"[<>=!~ ]", d, maxsplit=1)[0] for d in cfg["project"]["dependencies"])
    assert names == ["fastapi", "httpx", "uvicorn"]


def test_the_watcher_imports_only_the_standard_library() -> None:
    tree = ast.parse((ROOT / "scripts" / "telegram_watcher.py").read_text(encoding="utf-8"))
    roots = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    roots |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module and n.level == 0}
    assert roots <= set(sys.stdlib_module_names), roots - set(sys.stdlib_module_names)
    assert "home_guardrail" not in roots, "standalone: it does not import the proxy either"


# ---- shipped files ------------------------------------------------------------------------------------------------


def test_env_example_is_placeholders_only_and_loads() -> None:
    env: dict[str, str] = {}
    tw.load_env_file(ROOT / ".env.telegram-watcher.example", env)
    assert env["TELEGRAM_BOT_TOKEN"] == "" and env["TELEGRAM_CHAT_ID"] == "" and env["NONCEGATE_API_TOKEN"] == ""
    assert env["NONCEGATE_BASE_URL"] == "http://127.0.0.1:8180"
    assert env["WATCHER_STATE_FILE"].startswith("data/"), "the default cursor lives under the git-ignored data/ folder"
    text = (ROOT / ".env.telegram-watcher.example").read_text(encoding="utf-8")
    assert not SECRET_SHAPED.search(text)
    assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text.replace("127.0.0.1", "")), "no address other than loopback"


def test_gitignore_keeps_real_settings_and_the_cursor_out_but_the_example_in() -> None:
    lines = [ln.strip() for ln in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert ".env.*" in lines and "!.env.telegram-watcher.example" in lines
    assert lines.index("!.env.telegram-watcher.example") > lines.index(".env.*"), "the exception must come after the rule it overrides"
    assert "data/" in lines and "telegram-watcher.state*.json" in lines
    assert tw.DEFAULT_STATE_FILE.startswith("data/")


def test_readmes_document_the_ui_and_the_watcher() -> None:
    en = (ROOT / "README.md").read_text(encoding="utf-8")
    zh = (ROOT / "README.zh-TW.md").read_text(encoding="utf-8")
    for text in (en, zh):
        for needle in ("/ui", "scripts/telegram_watcher.py", "--once", "--dry-run", ".env.telegram-watcher.example", "STATE_FILE", "TELEGRAM_BOT_TOKEN"):
            assert needle in text, needle
    assert "offline" in en.lower() and "離線" in zh
