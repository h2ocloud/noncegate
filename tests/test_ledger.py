"""The SQLite decision ledger: writing, querying, replay inputs, tamper evidence, approvals."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

from home_guardrail.ledger import ApprovalError, EventRecord, HitRecord, Ledger, ToolCallRecord, parse_since


@pytest.fixture
def ledger(tmp_path: Path) -> Ledger:
    return Ledger(tmp_path / "l.sqlite3")


def event(verdict: str = "allowed", **kw) -> EventRecord:
    return EventRecord(kind=kw.pop("kind", "chat"), verdict=verdict, model=kw.pop("model", "m1"), request={"messages": [{"role": "user", "content": "hi"}]}, response={"choices": []}, **kw)


def test_the_ledger_is_one_sqlite_file_in_wal_mode(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "dir" / "ledger.sqlite3"
    led = Ledger(path)
    led.record_event(event())
    assert path.is_file()
    assert sqlite3.connect(path).execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_event_round_trip_with_hits_and_tool_calls(ledger: Ledger) -> None:
    ev = event(
        "tool_blocked",
        hits=[HitRecord("request", "ignore_previous", "high", "messages[2]:tool", "flagged", "ignore all previous"), HitRecord("tool", "fs.rm_critical", "high", "choices[0]", "blocked", "x")],
        tool_calls=[ToolCallRecord("run_shell", "ab" * 32, "deny", [{"id": "fs.rm_critical", "tier": "deny"}], {"command": "rm -rf /"}, call_id="call_1")],
        meta={"fenced_parts": 1},
        nonce_fp="abc123",
    )
    eid = ledger.record_event(ev)
    got = ledger.get_event(eid)
    assert got is not None
    assert got["verdict"] == "tool_blocked" and got["model"] == "m1" and got["meta"] == {"fenced_parts": 1}
    assert [h["kind"] for h in got["hits"]] == ["ignore_previous", "fs.rm_critical"]
    assert got["tool_calls"][0]["name"] == "run_shell" and got["tool_calls"][0]["arguments"] == {"command": "rm -rf /"}
    assert got["tool_calls"][0]["rules"][0]["id"] == "fs.rm_critical"
    assert got["request"]["messages"][0]["content"] == "hi" and got["bodies_stored"] is True
    assert ledger.get_event(9999) is None


def test_bodies_and_excerpts_can_be_left_out_of_a_read(ledger: Ledger) -> None:
    eid = ledger.record_event(event(hits=[HitRecord("request", "k", "high", "s", "a", "SECRET-EXCERPT")], tool_calls=[ToolCallRecord("t", "0" * 64, "allow", [], {"x": 1})]))
    lean = ledger.get_event(eid, include_bodies=False, include_excerpts=False)
    assert lean is not None
    assert "request" not in lean and "response" not in lean
    assert "excerpt" not in lean["hits"][0]
    assert "arguments" not in lean["tool_calls"][0]


def test_store_bodies_false_keeps_decisions_but_not_content(tmp_path: Path) -> None:
    led = Ledger(tmp_path / "l.sqlite3", store_bodies=False)
    eid = led.record_event(event(tool_calls=[ToolCallRecord("t", "0" * 64, "allow", [], {"secret": "x"})]))
    got = led.get_event(eid)
    assert got is not None
    assert got["request"] is None and got["response"] is None and got["bodies_stored"] is False
    assert got["tool_calls"][0]["arguments"] is None
    assert led.verify_chain()["ok"] is True


def test_list_filters(ledger: Ledger) -> None:
    ledger.record_event(event("allowed", model="a"))
    ledger.record_event(event("blocked", model="b", hits=[HitRecord("request", "ignore_previous", "high")]))
    ledger.record_event(event("tool_blocked", model="a", tool_calls=[ToolCallRecord("run_shell", "1" * 64, "deny", [{"id": "fs.rm_critical", "tier": "deny"}])]))
    ledger.record_event(event("allowed", kind="models"))
    assert [e["verdict"] for e in ledger.list_events()] == ["allowed", "tool_blocked", "blocked", "allowed"], "newest first"
    assert [e["model"] for e in ledger.list_events(verdict="allowed", kind="chat")] == ["a"]
    assert len(ledger.list_events(model="a")) == 2
    assert [e["verdict"] for e in ledger.list_events(rule="ignore_previous")] == ["blocked"]
    assert [e["verdict"] for e in ledger.list_events(rule="fs.rm_critical")] == ["tool_blocked"]
    assert [e["verdict"] for e in ledger.list_events(tool="run_shell")] == ["tool_blocked"]
    assert len(ledger.list_events(limit=2)) == 2
    page2 = ledger.list_events(limit=2, before_id=ledger.list_events(limit=2)[-1]["id"])
    assert [e["id"] for e in page2] == [2, 1]
    assert len(ledger.list_events(since="1h")) == 4
    assert len(ledger.list_events(since="2000-01-01T00:00:00Z")) == 4
    assert ledger.list_events(since="2999-01-01T00:00:00Z") == []
    listed = ledger.list_events(rule="fs.rm_critical")[0]
    assert listed["hit_kinds"] == [] and listed["tool_decisions"] == [{"name": "run_shell", "decision": "deny"}]


def test_parse_since() -> None:
    assert parse_since(None) is None
    assert parse_since("24h") < parse_since("1h")  # type: ignore[operator]
    assert parse_since("2026-01-02T03:04:05Z") == "2026-01-02T03:04:05.000+00:00"
    with pytest.raises(ValueError):
        parse_since("yesterday")


def test_summary_counts(ledger: Ledger) -> None:
    ledger.record_event(event("allowed"))
    ledger.record_event(event("blocked", hits=[HitRecord("request", "ignore_previous", "high"), HitRecord("request", "role_marker", "medium")]))
    s = ledger.summary()
    assert s["events"] == 2 and s["by_verdict"] == {"allowed": 1, "blocked": 1}
    assert {(r["kind"], r["n"]) for r in s["rule_hits"]} == {("ignore_previous", 1), ("role_marker", 1)}
    assert ledger.counts() == {"events": 2, "rule_hits": 2, "tool_calls": 0, "pending_approvals": 0}


# ---- tamper evidence ---------------------------------------------------------------


def test_untouched_chain_verifies(ledger: Ledger) -> None:
    assert ledger.verify_chain() == {"ok": True, "checked": 0, "first_bad_id": None, "reason": None}
    for _ in range(5):
        ledger.record_event(event(hits=[HitRecord("request", "k", "high")]))
    assert ledger.verify_chain()["ok"] is True and ledger.verify_chain()["checked"] == 5


def _raw(path: str, sql: str, *params) -> None:
    con = sqlite3.connect(path)
    con.execute(sql, params)
    con.commit()
    con.close()


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        ("UPDATE events SET verdict='allowed' WHERE id=3", ()),
        ("DELETE FROM rule_hits WHERE event_id=3", ()),
        ("UPDATE tool_calls SET decision='allow' WHERE event_id=3", ()),
        ("UPDATE events SET http_status=500 WHERE id=3", ()),
        ("DELETE FROM events WHERE id=2", ()),
    ],
)
def test_edits_to_history_are_detected(tmp_path: Path, sql: str, params: tuple) -> None:
    led = Ledger(tmp_path / "l.sqlite3")
    for i in range(5):
        led.record_event(event("blocked", hits=[HitRecord("request", "k", "high")], tool_calls=[ToolCallRecord("t", "0" * 64, "deny", [])] if i == 2 else []))
    assert led.verify_chain()["ok"]
    _raw(led.path, sql, *params)
    verdict = led.verify_chain()
    assert verdict["ok"] is False and verdict["first_bad_id"] is not None


def test_pruning_old_rows_keeps_the_chain_valid(tmp_path: Path) -> None:
    led = Ledger(tmp_path / "l.sqlite3")
    for _ in range(4):
        led.record_event(event())
    _raw(led.path, "UPDATE events SET ts='2000-01-01T00:00:00.000+00:00' WHERE id<=2")
    # Rewriting ts invalidates those rows' hashes, so prune them as retention would, then verify the rest.
    assert led.prune(90) == 2
    assert led.verify_chain() == {"ok": True, "checked": 2, "first_bad_id": None, "reason": None}
    assert led.prune(0) == 0, "retention 0 keeps everything"


def test_concurrent_writers_keep_the_chain_intact(tmp_path: Path) -> None:
    led = Ledger(tmp_path / "l.sqlite3")

    def work() -> None:
        for _ in range(20):
            led.record_event(event())

    threads = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert led.counts()["events"] == 80 and led.verify_chain()["ok"]


# ---- approvals ---------------------------------------------------------------------


def make_approval(led: Ledger, name: str = "run_shell", digest: str = "d" * 64, ttl: int = 60) -> int:
    return led.create_approval(event_id=None, tool_name=name, args_sha256=digest, preview="Run command: git push --force", rules=[{"id": "git.destructive"}], ttl_s=ttl)


def test_approval_lifecycle_approve_then_consume_once(ledger: Ledger) -> None:
    aid = make_approval(ledger)
    assert ledger.get_approval(aid)["status"] == "pending"  # type: ignore[index]
    assert ledger.consume_approval("run_shell", "d" * 64) is None, "pending is not approval"
    decided = ledger.decide_approval(aid, "approve", decided_by="me", note="ok")
    assert decided["status"] == "approved" and decided["decided_by"] == "me"
    assert ledger.consume_approval("run_shell", "other" * 12 + "abcd") is None, "bound to the exact arguments"
    assert ledger.consume_approval("other_tool", "d" * 64) is None, "bound to the exact tool"
    assert ledger.consume_approval("run_shell", "d" * 64) == aid
    assert ledger.consume_approval("run_shell", "d" * 64) is None, "single use"
    assert ledger.get_approval(aid)["status"] == "consumed"  # type: ignore[index]


def test_denied_and_decided_approvals_cannot_be_redecided(ledger: Ledger) -> None:
    aid = make_approval(ledger)
    assert ledger.decide_approval(aid, "deny")["status"] == "denied"
    assert ledger.consume_approval("run_shell", "d" * 64) is None
    with pytest.raises(ApprovalError) as exc:
        ledger.decide_approval(aid, "approve")
    assert exc.value.code == "not_pending"
    with pytest.raises(ApprovalError) as exc2:
        ledger.decide_approval(999, "approve")
    assert exc2.value.code == "not_found"
    with pytest.raises(ApprovalError) as exc3:
        ledger.decide_approval(make_approval(ledger, digest="e" * 64), "maybe")
    assert exc3.value.code == "invalid_decision"


def test_approvals_expire(ledger: Ledger) -> None:
    aid = make_approval(ledger)
    ledger.decide_approval(aid, "approve")
    _raw(ledger.path, "UPDATE approvals SET expires_at='2000-01-01T00:00:00.000+00:00'")
    assert ledger.consume_approval("run_shell", "d" * 64) is None
    assert ledger.get_approval(aid)["status"] == "expired"  # type: ignore[index]
    pending = make_approval(ledger, digest="f" * 64)
    _raw(ledger.path, "UPDATE approvals SET expires_at='2000-01-01T00:00:00.000+00:00' WHERE id=?", pending)
    with pytest.raises(ApprovalError):
        ledger.decide_approval(pending, "approve")


def test_one_pending_approval_per_exact_call(ledger: Ledger) -> None:
    a = make_approval(ledger)
    assert make_approval(ledger) == a, "asking twice must not create a second row to approve"
    assert make_approval(ledger, digest="9" * 64) != a
    assert len(ledger.list_approvals("pending")) == 2
    with pytest.raises(ValueError):
        ledger.list_approvals("bogus")
