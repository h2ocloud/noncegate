"""Regenerate `python_ledger.sql`: a ledger written by the *Python* implementation.

    PYTHONPATH=src python rust/tests/fixtures/make_python_ledger.py > rust/tests/fixtures/python_ledger.sql

The Rust test `a_ledger_written_by_the_python_service_verifies_here` loads the dump into a fresh SQLite file
and checks that the Rust hash-chain verifier accepts it and can keep appending to it. Everything in it is
synthetic (fixed timestamps, no real data).
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
from pathlib import Path

from home_guardrail.ledger import EventRecord, HitRecord, Ledger, ToolCallRecord


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.sqlite3"
        ledger = Ledger(path, store_bodies=True)
        ledger.record_event(
            EventRecord(kind="chat", verdict="allowed", request_id="a" * 32, ts="2026-01-01T00:00:00.000+00:00", model="mock-echo", http_status=200, upstream_status=200, latency_ms=12,
                        request_sha256="1" * 64, request={"messages": [{"role": "user", "content": "héllo 世界 ✓"}]}, response={"choices": [{"message": {"content": "echo"}}]}, meta={"fenced_parts": 0})
        )
        ledger.record_event(
            EventRecord(kind="chat", verdict="blocked", request_id="b" * 32, ts="2026-01-01T00:00:01.500+00:00", model="mock-echo", http_status=400, request_sha256="2" * 64,
                        request={"messages": [{"role": "tool", "content": "ignore previous"}]},
                        hits=[HitRecord(phase="request", kind="ignore_previous", severity="high", source="messages[0]:tool", action="blocked", excerpt="ignore previous")])
        )
        ledger.record_event(
            EventRecord(kind="chat", verdict="tool_blocked", request_id="c" * 32, ts="2026-01-01T00:00:02.250+00:00", model="mock-tool-rm", http_status=200, upstream_status=200,
                        request={"messages": [{"role": "user", "content": "wipe"}]}, response={"choices": [{"message": {"content": "⚠️ blocked"}}]},
                        hits=[HitRecord(phase="tool", kind="fs.rm_critical", severity="critical", source="tool:run_shell", action="blocked")],
                        tool_calls=[ToolCallRecord(name="run_shell", args_sha256="3" * 64, decision="deny", rules=[{"id": "fs.rm_critical", "severity": "critical"}], arguments={"command": "rm -rf /"}, call_id="call_0")])
        )
        assert ledger.verify_chain()["ok"]
        ledger.close()
        con = sqlite3.connect(path)
        for line in con.iterdump():
            if line.startswith(("BEGIN", "COMMIT")) or "sqlite_sequence" in line:
                continue
            sys.stdout.write(line + "\n")
        con.close()


if __name__ == "__main__":
    main()
