"""Turn a stored ledger event into an ordered, human-readable replay."""

from __future__ import annotations

from typing import Any

from .config import Settings
from .guard import reevaluate

__all__ = ["build_replay"]


def build_replay(event: dict[str, Any], settings: Settings, *, reevaluate_now: bool = False) -> dict[str, Any]:
    """Steps the guardrail went through for ``event``, optionally re-judged by today's rules."""
    meta = event.get("meta") or {}
    hits = event.get("hits") or []
    verdict = event["verdict"]
    steps: list[dict[str, Any]] = [
        {
            "phase": "received",
            "at": event["ts"],
            "detail": {"kind": event["kind"], "model": event.get("model"), "stream": event.get("stream"), "client": event.get("client"), "request_sha256": event.get("request_sha256")},
        }
    ]
    if event["kind"] == "chat":
        req_hits = [{k: h.get(k) for k in ("kind", "severity", "source", "action", "excerpt") if k in h} for h in hits if h["phase"] == "request"]
        steps.append(
            {
                "phase": "request_guard",
                "detail": {
                    "hits": req_hits,
                    "fenced_parts": meta.get("fenced_parts", 0),
                    "truncated_parts": meta.get("truncated_parts", 0),
                    "degraded": meta.get("degraded", False),
                    "blocked": verdict == "blocked",
                    "nonce_fingerprint": event.get("nonce_fp"),
                },
            }
        )
        if verdict not in ("blocked", "rejected"):
            steps.append({"phase": "upstream", "detail": {"status": event.get("upstream_status"), "latency_ms": event.get("latency_ms"), "error": event.get("error")}})
        if verdict not in ("blocked", "rejected", "error"):
            steps.append({"phase": "response_guard", "detail": {"redactions": meta.get("redactions", {}), "hits": [{k: h.get(k) for k in ("kind", "action", "excerpt") if k in h} for h in hits if h["phase"] == "response"]}})
            steps.append(
                {
                    "phase": "tool_gate",
                    "detail": {
                        "calls": [
                            {"name": t["name"], "decision": t["decision"], "rules": [r["id"] for r in t["rules"]], "approval_id": t.get("approval_id"), "args_sha256": t["args_sha256"]}
                            for t in event.get("tool_calls", [])
                        ]
                    },
                }
            )
    steps.append({"phase": "delivered", "detail": {"verdict": verdict, "http_status": event.get("http_status")}})
    for number, step in enumerate(steps, 1):
        step["step"] = number
    replay: dict[str, Any] = {"event": {k: event[k] for k in ("id", "request_id", "ts", "kind", "model", "verdict", "http_status", "entry_hash")}, "steps": steps}
    if "request" in event:
        replay["request"] = event["request"]
        replay["response"] = event.get("response")
    if reevaluate_now:
        replay["reevaluation"] = reevaluate(event, settings) if event.get("bodies_stored") else {"changed": None, "error": "bodies were not stored for this event (GUARDRAIL_LEDGER_STORE_BODIES=false)"}
    return replay
