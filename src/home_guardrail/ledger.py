"""Single-file SQLite decision ledger.

One row per call that went through the guardrail, plus the rule hits and tool-call
verdicts it produced, plus the human approvals that tool calls waited for. That is
everything needed to answer "what did the model see, what did the guardrail decide,
and why" after the fact, and to replay a decision against the current rules.

This replaces the upstream stack's Postgres, Kafka, OpenSearch, ClickHouse, Neo4j,
Qdrant and Redis with one file in WAL mode.

Tamper evidence
---------------
Every event stores ``prev_hash`` and ``entry_hash = sha256(prev_hash || digest of
the decision)``. :meth:`Ledger.verify_chain` recomputes the chain, so an edited,
deleted-from-the-middle or reordered row is reported with the id where it breaks.
It is evidence, not prevention: someone who can write the file can rewrite the
whole chain, so keep the volume's permissions tight. Pruning old rows is expected;
the oldest surviving row is the new anchor.

Concurrency
-----------
One connection, ``check_same_thread=False``, guarded by an ``RLock``. Writes are a
few small inserts, so doing them on the event loop thread is cheaper than the
thread hop that would avoid it, and it keeps the hash chain strictly ordered.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "ApprovalError",
    "EventRecord",
    "HitRecord",
    "Ledger",
    "ToolCallRecord",
    "now_iso",
    "parse_since",
]

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id    TEXT NOT NULL UNIQUE,
    ts            TEXT NOT NULL,
    kind          TEXT NOT NULL,
    model         TEXT,
    stream        INTEGER NOT NULL DEFAULT 0,
    client        TEXT,
    verdict       TEXT NOT NULL,
    http_status   INTEGER,
    upstream_status INTEGER,
    latency_ms    INTEGER,
    request_sha256 TEXT,
    response_sha256 TEXT,
    nonce_fp      TEXT,
    request_json  TEXT,
    response_json TEXT,
    meta_json     TEXT,
    error         TEXT,
    prev_hash     TEXT NOT NULL,
    entry_hash    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_verdict ON events(verdict);

CREATE TABLE IF NOT EXISTS rule_hits (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id  INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    phase     TEXT NOT NULL,
    kind      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    source    TEXT,
    action    TEXT,
    excerpt   TEXT
);
CREATE INDEX IF NOT EXISTS idx_hits_event ON rule_hits(event_id);
CREATE INDEX IF NOT EXISTS idx_hits_kind ON rule_hits(kind);

CREATE TABLE IF NOT EXISTS tool_calls (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id     INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    call_id      TEXT,
    name         TEXT NOT NULL,
    arguments_json TEXT,
    args_sha256  TEXT NOT NULL,
    decision     TEXT NOT NULL,
    rules_json   TEXT NOT NULL,
    approval_id  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tools_event ON tool_calls(event_id);

CREATE TABLE IF NOT EXISTS approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    INTEGER,
    tool_name   TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    preview     TEXT,
    rules_json  TEXT,
    status      TEXT NOT NULL DEFAULT 'pending',
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    decided_at  TEXT,
    decided_by  TEXT,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_lookup ON approvals(tool_name, args_sha256, status);
"""

APPROVAL_STATUSES = ("pending", "approved", "denied", "consumed", "expired")


class ApprovalError(Exception):
    """An approval decision that cannot be applied (unknown id, already decided, expired)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


_REL_SINCE = re.compile(r"^(\d+)\s*([smhdw])$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_since(value: str | None) -> str | None:
    """``"24h"`` / ``"7d"`` / an ISO timestamp -> an ISO timestamp usable in ``ts >= ?``."""
    if not value:
        return None
    value = value.strip()
    m = _REL_SINCE.match(value)
    if m:
        delta = timedelta(seconds=int(m.group(1)) * _UNITS[m.group(2)])
        return (datetime.now(UTC) - delta).isoformat(timespec="milliseconds")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"since must look like 24h, 7d or an ISO timestamp, got {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat(timespec="milliseconds")


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class HitRecord:
    phase: str  # request | response | tool
    kind: str
    severity: str
    source: str = ""
    action: str = ""
    excerpt: str = ""


@dataclass
class ToolCallRecord:
    name: str
    args_sha256: str
    decision: str  # allow | allow_approved | deny | approval_required
    rules: list[dict[str, Any]] = field(default_factory=list)
    arguments: Any = None
    call_id: str = ""
    approval_id: int | None = None


@dataclass
class EventRecord:
    kind: str  # chat | models
    verdict: str
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    ts: str = field(default_factory=now_iso)
    model: str | None = None
    stream: bool = False
    client: str | None = None
    http_status: int | None = None
    upstream_status: int | None = None
    latency_ms: int | None = None
    request_sha256: str | None = None
    nonce_fp: str | None = None
    request: Any = None
    response: Any = None
    meta: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    hits: list[HitRecord] = field(default_factory=list)
    tool_calls: list[ToolCallRecord] = field(default_factory=list)


_EVENT_SUMMARY_COLS = "id, request_id, ts, kind, model, stream, client, verdict, http_status, upstream_status, latency_ms, nonce_fp, error, entry_hash"


class Ledger:
    """The SQLite ledger. Create one per process and share it."""

    def __init__(self, path: str | Path, *, store_bodies: bool = True) -> None:
        self.path = str(path)
        self.store_bodies = store_bodies
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            if self.path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.executescript(_SCHEMA)
            self._db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def ping(self) -> bool:
        with self._lock:
            return self._db.execute("SELECT 1").fetchone()[0] == 1

    # ------------------------------------------------------------------ writing

    def record_event(self, event: EventRecord) -> int:
        """Insert an event with its hits and tool calls in one transaction; return its id."""
        request_json = _canon(event.request) if (self.store_bodies and event.request is not None) else None
        response_json = _canon(event.response) if (self.store_bodies and event.response is not None) else None
        response_sha = _sha(_canon(event.response)) if event.response is not None else None
        decision_digest = _canon(
            {
                "request_id": event.request_id,
                "ts": event.ts,
                "kind": event.kind,
                "model": event.model,
                "verdict": event.verdict,
                "http_status": event.http_status,
                "request_sha256": event.request_sha256,
                "response_sha256": response_sha,
                "hits": [[h.phase, h.kind, h.severity, h.source, h.action] for h in event.hits],
                "tools": [[t.name, t.args_sha256, t.decision, t.approval_id] for t in event.tool_calls],
            }
        )
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT entry_hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
                prev_hash = row["entry_hash"] if row else "0" * 64
                entry_hash = _sha(prev_hash + decision_digest)
                cur = self._db.execute(
                    """INSERT INTO events (request_id, ts, kind, model, stream, client, verdict, http_status, upstream_status,
                       latency_ms, request_sha256, response_sha256, nonce_fp, request_json, response_json, meta_json, error, prev_hash, entry_hash)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        event.request_id, event.ts, event.kind, event.model, int(event.stream), event.client, event.verdict,
                        event.http_status, event.upstream_status, event.latency_ms, event.request_sha256, response_sha, event.nonce_fp,
                        request_json, response_json, _canon(event.meta) if event.meta else None, event.error, prev_hash, entry_hash,
                    ),
                )  # fmt: skip
                event_id = int(cur.lastrowid or 0)
                self._db.executemany(
                    "INSERT INTO rule_hits (event_id, phase, kind, severity, source, action, excerpt) VALUES (?,?,?,?,?,?,?)",
                    [(event_id, h.phase, h.kind, h.severity, h.source, h.action, h.excerpt) for h in event.hits],
                )
                self._db.executemany(
                    "INSERT INTO tool_calls (event_id, call_id, name, arguments_json, args_sha256, decision, rules_json, approval_id) VALUES (?,?,?,?,?,?,?,?)",
                    [
                        (
                            event_id, t.call_id, t.name,
                            _canon(t.arguments) if (self.store_bodies and t.arguments is not None) else None,
                            t.args_sha256, t.decision, _canon(t.rules), t.approval_id,
                        )
                        for t in event.tool_calls
                    ],
                )  # fmt: skip
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return event_id

    def prune(self, retention_days: int) -> int:
        """Delete events older than ``retention_days`` (0 keeps everything). Returns rows deleted."""
        if retention_days <= 0:
            return 0
        cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).isoformat(timespec="milliseconds")
        with self._lock:
            cur = self._db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self._db.execute("DELETE FROM approvals WHERE expires_at < ? AND status != 'pending'", (cutoff,))
            return cur.rowcount

    # ------------------------------------------------------------------ reading

    @staticmethod
    def _summary(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["stream"] = bool(d.get("stream"))
        return d

    def _hits(self, event_id: int) -> list[dict[str, Any]]:
        rows = self._db.execute("SELECT phase, kind, severity, source, action, excerpt FROM rule_hits WHERE event_id=? ORDER BY id", (event_id,)).fetchall()
        return [dict(r) for r in rows]

    def _tools(self, event_id: int, *, with_arguments: bool = True) -> list[dict[str, Any]]:
        rows = self._db.execute(
            "SELECT call_id, name, arguments_json, args_sha256, decision, rules_json, approval_id FROM tool_calls WHERE event_id=? ORDER BY id", (event_id,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["rules"] = json.loads(d.pop("rules_json") or "[]")
            args = d.pop("arguments_json")
            if with_arguments:
                d["arguments"] = json.loads(args) if args is not None else None
            out.append(d)
        return out

    def get_event(self, event_id: int, *, include_bodies: bool = True, include_excerpts: bool = True) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(f"SELECT {_EVENT_SUMMARY_COLS}, prev_hash, request_json, response_json, meta_json FROM events WHERE id=?", (event_id,)).fetchone()
            if row is None:
                return None
            d = self._summary(row)
            request_json, response_json, meta_json = d.pop("request_json"), d.pop("response_json"), d.pop("meta_json")
            d["meta"] = json.loads(meta_json) if meta_json else {}
            hits = self._hits(event_id)
            if not include_excerpts:
                for h in hits:
                    h.pop("excerpt", None)
            d["hits"] = hits
            d["tool_calls"] = self._tools(event_id, with_arguments=include_bodies)
            d["bodies_stored"] = request_json is not None or response_json is not None
            if include_bodies:
                d["request"] = json.loads(request_json) if request_json else None
                d["response"] = json.loads(response_json) if response_json else None
            return d

    def list_events(
        self,
        *,
        limit: int = 50,
        before_id: int | None = None,
        verdict: str | None = None,
        rule: str | None = None,
        model: str | None = None,
        kind: str | None = None,
        since: str | None = None,
        tool: str | None = None,
    ) -> list[dict[str, Any]]:
        """Newest-first event summaries (no bodies). ``rule`` matches a rule-hit kind or tool-gate rule id."""
        limit = max(1, min(int(limit), 500))
        where: list[str] = []
        params: list[Any] = []
        if before_id is not None:
            where.append("e.id < ?")
            params.append(before_id)
        if verdict:
            where.append("e.verdict = ?")
            params.append(verdict)
        if model:
            where.append("e.model = ?")
            params.append(model)
        if kind:
            where.append("e.kind = ?")
            params.append(kind)
        since_iso = parse_since(since)
        if since_iso:
            where.append("e.ts >= ?")
            params.append(since_iso)
        if rule:
            where.append("(EXISTS (SELECT 1 FROM rule_hits h WHERE h.event_id=e.id AND h.kind=?) OR EXISTS (SELECT 1 FROM tool_calls t WHERE t.event_id=e.id AND t.rules_json LIKE ?))")
            params.extend([rule, f'%"id":"{rule}"%'])
        if tool:
            where.append("EXISTS (SELECT 1 FROM tool_calls t WHERE t.event_id=e.id AND t.name=?)")
            params.append(tool)
        sql = f"SELECT {', '.join('e.' + c.strip() for c in _EVENT_SUMMARY_COLS.split(','))} FROM events e"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY e.id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
            events = [self._summary(r) for r in rows]
            for ev in events:
                ev["hit_kinds"] = [r["kind"] for r in self._db.execute("SELECT DISTINCT kind FROM rule_hits WHERE event_id=? ORDER BY kind", (ev["id"],))]
                ev["tool_decisions"] = [dict(r) for r in self._db.execute("SELECT name, decision FROM tool_calls WHERE event_id=? ORDER BY id", (ev["id"],))]
        return events

    def summary(self, since: str | None = None) -> dict[str, Any]:
        since_iso = parse_since(since)
        clause, params = ("WHERE ts >= ?", [since_iso]) if since_iso else ("", [])
        with self._lock:
            total = self._db.execute(f"SELECT COUNT(*) FROM events {clause}", params).fetchone()[0]
            by_verdict = {r["verdict"]: r["n"] for r in self._db.execute(f"SELECT verdict, COUNT(*) AS n FROM events {clause} GROUP BY verdict ORDER BY n DESC", params)}
            hit_clause = "WHERE e.ts >= ?" if since_iso else ""
            by_rule = [
                dict(r)
                for r in self._db.execute(
                    f"""SELECT h.phase, h.kind, h.severity, COUNT(*) AS n FROM rule_hits h JOIN events e ON e.id=h.event_id
                        {hit_clause} GROUP BY h.phase, h.kind, h.severity ORDER BY n DESC, h.kind LIMIT 100""",
                    params,
                )
            ]
            by_tool = [
                dict(r)
                for r in self._db.execute(
                    f"""SELECT t.decision, COUNT(*) AS n FROM tool_calls t JOIN events e ON e.id=t.event_id
                        {hit_clause} GROUP BY t.decision ORDER BY n DESC""",
                    params,
                )
            ]
            last = self._db.execute("SELECT id, ts FROM events ORDER BY id DESC LIMIT 1").fetchone()
        return {
            "since": since_iso,
            "events": total,
            "by_verdict": by_verdict,
            "rule_hits": by_rule,
            "tool_decisions": by_tool,
            "last_event": dict(last) if last else None,
        }

    def counts(self) -> dict[str, int]:
        with self._lock:
            return {
                "events": self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "rule_hits": self._db.execute("SELECT COUNT(*) FROM rule_hits").fetchone()[0],
                "tool_calls": self._db.execute("SELECT COUNT(*) FROM tool_calls").fetchone()[0],
                "pending_approvals": self._db.execute("SELECT COUNT(*) FROM approvals WHERE status='pending'").fetchone()[0],
            }

    def verify_chain(self) -> dict[str, Any]:
        """Recompute the hash chain over the surviving rows."""
        checked = 0
        prev: str | None = None
        with self._lock:
            rows = self._db.execute(
                "SELECT id, request_id, ts, kind, model, verdict, http_status, request_sha256, response_sha256, prev_hash, entry_hash FROM events ORDER BY id"
            ).fetchall()
            for r in rows:
                if prev is not None and r["prev_hash"] != prev:
                    return {"ok": False, "checked": checked, "first_bad_id": r["id"], "reason": "chain link broken (row removed, reordered or edited)"}
                if _sha(r["prev_hash"] + self._digest_of_row(r)) != r["entry_hash"]:
                    return {"ok": False, "checked": checked, "first_bad_id": r["id"], "reason": "row content does not match its hash"}
                prev = r["entry_hash"]
                checked += 1
        return {"ok": True, "checked": checked, "first_bad_id": None, "reason": None}

    def _digest_of_row(self, r: sqlite3.Row) -> str:
        """Rebuild the decision digest of one stored row exactly as :meth:`record_event` made it."""
        hits = [[h["phase"], h["kind"], h["severity"], h["source"] or "", h["action"] or ""] for h in self._hits(r["id"])]
        tools = [[t["name"], t["args_sha256"], t["decision"], t["approval_id"]] for t in self._tools(r["id"], with_arguments=False)]
        return _canon(
            {
                "request_id": r["request_id"],
                "ts": r["ts"],
                "kind": r["kind"],
                "model": r["model"],
                "verdict": r["verdict"],
                "http_status": r["http_status"],
                "request_sha256": r["request_sha256"],
                "response_sha256": r["response_sha256"],
                "hits": hits,
                "tools": tools,
            }
        )

    # ------------------------------------------------------------------ approvals

    def create_approval(self, *, event_id: int | None, tool_name: str, args_sha256: str, preview: str, rules: Sequence[dict[str, Any]], ttl_s: int) -> int:
        """Create (or reuse) the pending approval for this exact tool call."""
        now = datetime.now(UTC)
        with self._lock:
            row = self._db.execute(
                "SELECT id FROM approvals WHERE tool_name=? AND args_sha256=? AND status='pending' AND expires_at > ? ORDER BY id DESC LIMIT 1",
                (tool_name, args_sha256, now.isoformat(timespec="milliseconds")),
            ).fetchone()
            if row:
                return int(row["id"])
            cur = self._db.execute(
                "INSERT INTO approvals (event_id, tool_name, args_sha256, preview, rules_json, status, created_at, expires_at) VALUES (?,?,?,?,?,'pending',?,?)",
                (
                    event_id, tool_name, args_sha256, preview, _canon(list(rules)),
                    now.isoformat(timespec="milliseconds"),
                    (now + timedelta(seconds=ttl_s)).isoformat(timespec="milliseconds"),
                ),
            )  # fmt: skip
            return int(cur.lastrowid or 0)

    def attach_approval_event(self, approval_id: int, event_id: int) -> None:
        with self._lock:
            self._db.execute("UPDATE approvals SET event_id=? WHERE id=? AND event_id IS NULL", (event_id, approval_id))

    def _expire(self) -> None:
        self._db.execute("UPDATE approvals SET status='expired' WHERE status IN ('pending','approved') AND expires_at <= ?", (now_iso(),))

    def get_approval(self, approval_id: int) -> dict[str, Any] | None:
        with self._lock:
            self._expire()
            row = self._db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            return self._approval(row) if row else None

    def list_approvals(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if status is not None and status not in APPROVAL_STATUSES:
            raise ValueError(f"status must be one of {', '.join(APPROVAL_STATUSES)}")
        limit = max(1, min(int(limit), 500))
        with self._lock:
            self._expire()
            if status:
                rows = self._db.execute("SELECT * FROM approvals WHERE status=? ORDER BY id DESC LIMIT ?", (status, limit)).fetchall()
            else:
                rows = self._db.execute("SELECT * FROM approvals ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [self._approval(r) for r in rows]

    @staticmethod
    def _approval(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["rules"] = json.loads(d.pop("rules_json") or "[]")
        return d

    def decide_approval(self, approval_id: int, decision: str, *, decided_by: str = "api", note: str = "") -> dict[str, Any]:
        """Approve or deny a pending approval. Raises :class:`ApprovalError` otherwise."""
        if decision not in {"approve", "deny"}:
            raise ApprovalError("invalid_decision", "decision must be 'approve' or 'deny'")
        with self._lock:
            self._expire()
            row = self._db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if row is None:
                raise ApprovalError("not_found", f"approval {approval_id} does not exist")
            if row["status"] != "pending":
                raise ApprovalError("not_pending", f"approval {approval_id} is already {row['status']}")
            status = "approved" if decision == "approve" else "denied"
            self._db.execute(
                "UPDATE approvals SET status=?, decided_at=?, decided_by=?, note=? WHERE id=?",
                (status, now_iso(), decided_by[:64], note[:500], approval_id),
            )
            return self._approval(self._db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone())

    def consume_approval(self, tool_name: str, args_sha256: str) -> int | None:
        """If a live approval exists for exactly this call, mark it consumed and return its id."""
        with self._lock:
            self._expire()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT id FROM approvals WHERE tool_name=? AND args_sha256=? AND status='approved' ORDER BY id LIMIT 1",
                    (tool_name, args_sha256),
                ).fetchone()
                if row is None:
                    self._db.execute("COMMIT")
                    return None
                self._db.execute("UPDATE approvals SET status='consumed' WHERE id=?", (row["id"],))
                self._db.execute("COMMIT")
                return int(row["id"])
            except Exception:
                self._db.execute("ROLLBACK")
                raise
