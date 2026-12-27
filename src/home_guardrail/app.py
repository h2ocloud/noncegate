"""The FastAPI application: an OpenAI-compatible guardrail proxy plus ledger, approval and MCP endpoints.

Endpoints
---------
``GET  /healthz``                      liveness/readiness, unauthenticated, says nothing sensitive
``POST /v1/chat/completions``          guarded proxy to the upstream model (``stream`` supported, buffered)
``GET  /v1/models``                    proxied model list
``GET  /v1/ledger``                    search events;  ``/v1/ledger/{id}`` detail;  ``/v1/ledger/{id}/replay``;  ``/v1/ledger/verify``
``GET  /v1/approvals``                 pending/decided human approvals;  ``POST /v1/approvals/{id}/decision``
``POST /v1/tools/preview``             dry-run a tool call
``POST /mcp``                          read-only MCP server (Streamable HTTP, own token)
``GET  /ui``                           read-only report page (static HTML/CSS/JS, carries no data; see ``webui.py``)

Everything except ``/healthz`` and the static ``/ui`` page requires ``Authorization: Bearer <token>`` and refuses
when no token is configured. Every call that reaches the model path is written to the
ledger **before** the reply is released; if the ledger cannot be written the reply is
withheld (503) rather than delivered unrecorded.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from . import __version__
from .auth import AuthFailure, authenticate
from .config import Settings, load_dotenv
from .guard import RequestError, guard_request, guard_response
from .ledger import ApprovalError, EventRecord, Ledger
from .mcp_server import handle_mcp_payload
from .redact import redact_text
from .replay import build_replay
from .sse import sse_events
from .toolgate import evaluate_tool_call, preview
from .upstream import Upstream, UpstreamError
from .webui import register_ui

__all__ = ["Runtime", "create_app"]

log = logging.getLogger("home_guardrail")


@dataclass
class Runtime:
    settings: Settings
    ledger: Ledger
    upstream: Upstream


def error_body(message: str, type_: str, code: str) -> dict[str, Any]:
    """OpenAI-style error envelope, so existing SDKs surface the message."""
    return {"error": {"message": message, "type": type_, "code": code, "param": None}}


def error_response(status: int, message: str, type_: str, code: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(error_body(message, type_, code), status_code=status, headers=headers)


def _runtime(request: Request) -> Runtime:
    return request.app.state.runtime  # type: ignore[no-any-return]


def _client_label(request: Request) -> str:
    raw = request.headers.get("x-guardrail-client") or request.headers.get("user-agent") or ""
    return redact_text("".join(ch for ch in raw if ch.isprintable())[:64])[0]


def _require(request: Request, which: str) -> JSONResponse | None:
    """Authenticate or return the refusal response."""
    s = _runtime(request).settings
    expected = s.api_token if which == "api" else s.mcp_token
    try:
        authenticate(request.headers.get("authorization"), expected, realm=which.upper())
    except AuthFailure as exc:
        headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
        return error_response(exc.status, exc.message, "authentication_error", exc.code, headers)
    return None


_MAX_JSON_DEPTH = 64


def _too_deep(value: Any) -> bool:
    """True if ``value`` nests deeper than ``_MAX_JSON_DEPTH``. Iterative, so hostile input cannot recurse."""
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict | list):
            if depth > _MAX_JSON_DEPTH:
                return True
            stack.extend((child, depth + 1) for child in (node.values() if isinstance(node, dict) else node))
    return False


async def _read_json(request: Request, limit: int) -> Any:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise RequestError(f"request body exceeds {limit} bytes", "body_too_large")
    chunks: list[bytes] = []
    size = 0
    async for part in request.stream():
        size += len(part)
        if size > limit:
            raise RequestError(f"request body exceeds {limit} bytes", "body_too_large")
        chunks.append(part)
    try:
        value = json.loads(b"".join(chunks) or b"null")
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise RequestError("request body is not valid JSON", "invalid_json") from exc
    if _too_deep(value):
        raise RequestError(f"request body nests deeper than {_MAX_JSON_DEPTH} levels", "invalid_json")
    return value


def _verdict(out_hits_nonempty: bool, *, degraded: bool, modified: bool, tool_blocked: bool) -> str:
    if tool_blocked:
        return "tool_blocked"
    if degraded:
        return "degraded"
    if modified:
        return "modified"
    return "flagged" if out_hits_nonempty else "allowed"


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is None:
        load_dotenv(".env")
        settings = Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        ledger = Ledger(settings.ledger_path, store_bodies=settings.ledger_store_bodies)
        pruned = ledger.prune(settings.ledger_retention_days)
        upstream = Upstream(settings)
        app.state.runtime = Runtime(settings, ledger, upstream)
        log.info(
            "home guardrail %s up: ledger=%s upstream=%s api_auth=%s mcp_auth=%s pruned=%d",
            __version__, settings.ledger_path, "set" if settings.upstream_configured else "MISSING",
            "ok" if settings.api_auth_configured else "NOT CONFIGURED (all requests refused)",
            "ok" if settings.mcp_auth_configured else "off (MCP refuses)", pruned,
        )  # fmt: skip

        async def janitor() -> None:
            """Apply retention daily, not only at start-up, so a service that never restarts does not grow forever."""
            while True:
                await asyncio.sleep(86_400)
                try:
                    removed = ledger.prune(settings.ledger_retention_days)
                    log.info("retention: removed %d old events", removed)
                except sqlite3.Error:
                    log.exception("retention pass failed")

        task = asyncio.create_task(janitor())
        try:
            yield
        finally:
            task.cancel()
            await upstream.aclose()
            ledger.close()

    # No docs/openapi routes: an unauthenticated schema page is surface for no benefit.
    app = FastAPI(title="Local LLM Guardrail", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    # ------------------------------------------------------------------ health

    @app.get("/healthz")
    async def healthz(request: Request) -> JSONResponse:
        rt = _runtime(request)
        try:
            ledger_ok = rt.ledger.ping()
        except sqlite3.Error:
            ledger_ok = False
        problems = []
        if not ledger_ok:
            problems.append("ledger")
        if not rt.settings.api_auth_configured:
            problems.append("api_token")
        if not rt.settings.upstream_configured:
            problems.append("upstream")
        body = {
            "status": "ok" if not problems else "misconfigured" if ledger_ok else "degraded",
            "version": __version__,
            "ledger": "ok" if ledger_ok else "error",
            "api_auth": "configured" if rt.settings.api_auth_configured else "missing",
            "mcp_auth": "configured" if rt.settings.mcp_auth_configured else "missing",
            "upstream": "configured" if rt.settings.upstream_configured else "missing",
        }
        return JSONResponse(body, status_code=200 if not problems else 503)

    # ------------------------------------------------------------------ proxy

    def _record(rt: Runtime, event: EventRecord) -> int | None:
        try:
            return rt.ledger.record_event(event)
        except sqlite3.Error:
            log.exception("ledger write failed; withholding the reply")
            return None

    def _ledger_down() -> JSONResponse:
        return error_response(503, "the decision ledger could not be written, so the reply was withheld", "guardrail_error", "ledger_unavailable")

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        rt = _runtime(request)
        started = time.monotonic()
        event = EventRecord(kind="chat", verdict="allowed", client=_client_label(request))

        def elapsed() -> int:
            return int((time.monotonic() - started) * 1000)

        try:
            body = await _read_json(request, rt.settings.max_body_bytes)
            out = guard_request(body, rt.settings)
        except RequestError as exc:
            event.verdict, event.http_status, event.error, event.latency_ms = "rejected", 413 if exc.code == "body_too_large" else 400, f"{exc.code}: {exc}", elapsed()
            event_id = _record(rt, event)
            resp = error_response(event.http_status, str(exc), "invalid_request_error", exc.code)
            if event_id is not None:
                resp.headers["X-Guardrail-Event"] = str(event_id)
            return resp

        event.model, event.stream, event.nonce_fp = out.model, out.stream, out.nonce_fp
        event.request, event.request_sha256, event.hits = out.stored_request, out.request_sha256, list(out.hits)
        event.meta = {"fenced_parts": out.fenced_parts, "degraded": out.degraded, "truncated_parts": out.truncated_parts}

        if out.blocked:
            event.verdict, event.http_status, event.latency_ms = "blocked", 400, elapsed()
            event.error = out.block_message
            event_id = _record(rt, event)
            if event_id is None:
                return _ledger_down()
            return error_response(400, out.block_message, "guardrail_blocked", "prompt_injection_blocked", {"X-Guardrail-Event": str(event_id), "X-Guardrail-Verdict": "blocked"})

        assert out.forwarded is not None
        try:
            upstream_reply = await rt.upstream.chat(out.forwarded)
        except UpstreamError as exc:
            event.verdict, event.http_status, event.upstream_status, event.latency_ms = "error", exc.status, exc.upstream_status, elapsed()
            event.error = f"{exc.code}: {exc.message}"
            event_id = _record(rt, event)
            return error_response(exc.status, exc.message, "upstream_error", exc.code, {"X-Guardrail-Event": str(event_id)} if event_id is not None else None)

        result = guard_response(upstream_reply, rt.settings, rt.ledger)
        event.response, event.upstream_status, event.http_status = result.delivered, 200, 200
        event.hits.extend(result.hits)
        event.tool_calls = result.tool_calls
        event.meta.update({"redactions": result.redactions.as_dict(), "blocked_tools": result.blocked_tools, "held_tools": result.held_tools})
        meaningful_hits = any(h.kind != "untrusted_truncated" for h in event.hits)
        event.verdict = _verdict(meaningful_hits, degraded=out.degraded, modified=out.modified or result.modified, tool_blocked=bool(result.blocked_tools or result.held_tools))
        event.latency_ms = elapsed()
        event_id = _record(rt, event)
        if event_id is None:
            return _ledger_down()
        for approval_id in result.approvals_created:
            rt.ledger.attach_approval_event(approval_id, event_id)
        headers = {"X-Guardrail-Event": str(event_id), "X-Guardrail-Verdict": event.verdict}
        log.info("chat event=%s model=%s verdict=%s ms=%s", event_id, out.model, event.verdict, event.latency_ms)
        if out.stream:
            return StreamingResponse(sse_events(result.delivered, include_usage=out.stream_include_usage), media_type="text/event-stream", headers={**headers, "Cache-Control": "no-cache"})
        return JSONResponse(result.delivered, headers=headers)

    @app.get("/v1/models")
    async def list_models(request: Request) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        rt = _runtime(request)
        started = time.monotonic()
        event = EventRecord(kind="models", verdict="allowed", client=_client_label(request))
        try:
            data = await rt.upstream.models()
        except UpstreamError as exc:
            event.verdict, event.http_status, event.upstream_status, event.error = "error", exc.status, exc.upstream_status, f"{exc.code}: {exc.message}"
            _record(rt, event)
            return error_response(exc.status, exc.message, "upstream_error", exc.code)
        event.http_status = event.upstream_status = 200
        event.latency_ms = int((time.monotonic() - started) * 1000)
        event_id = _record(rt, event)
        if event_id is None:
            return _ledger_down()
        return JSONResponse(data, headers={"X-Guardrail-Event": str(event_id)})

    # ------------------------------------------------------------------ ledger

    @app.get("/v1/ledger")
    async def ledger_list(
        request: Request,
        limit: int = Query(50, ge=1, le=500),
        before_id: int | None = None,
        verdict: str | None = None,
        rule: str | None = None,
        model: str | None = None,
        kind: str | None = None,
        since: str | None = None,
        tool: str | None = None,
    ) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        try:
            events = _runtime(request).ledger.list_events(limit=limit, before_id=before_id, verdict=verdict, rule=rule, model=model, kind=kind, since=since, tool=tool)
        except ValueError as exc:
            return error_response(400, str(exc), "invalid_request_error", "invalid_query")
        return JSONResponse({"object": "list", "data": events, "next_before_id": events[-1]["id"] if len(events) == limit else None})

    @app.get("/v1/ledger/verify")
    async def ledger_verify(request: Request) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        return JSONResponse(_runtime(request).ledger.verify_chain())

    @app.get("/v1/ledger/{event_id}")
    async def ledger_get(request: Request, event_id: int, bodies: bool = True) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        event = _runtime(request).ledger.get_event(event_id, include_bodies=bodies)
        if event is None:
            return error_response(404, f"event {event_id} not found", "invalid_request_error", "not_found")
        return JSONResponse(event)

    @app.get("/v1/ledger/{event_id}/replay")
    async def ledger_replay(request: Request, event_id: int, reevaluate: bool = False) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        rt = _runtime(request)
        event = rt.ledger.get_event(event_id, include_bodies=True)
        if event is None:
            return error_response(404, f"event {event_id} not found", "invalid_request_error", "not_found")
        return JSONResponse(build_replay(event, rt.settings, reevaluate_now=reevaluate))

    # ------------------------------------------------------------------ approvals & dry-run

    @app.get("/v1/approvals")
    async def approvals_list(request: Request, status: str | None = None, limit: int = Query(50, ge=1, le=500)) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        try:
            return JSONResponse({"object": "list", "data": _runtime(request).ledger.list_approvals(status, limit)})
        except ValueError as exc:
            return error_response(400, str(exc), "invalid_request_error", "invalid_query")

    @app.post("/v1/approvals/{approval_id}/decision")
    async def approvals_decide(request: Request, approval_id: int) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        rt = _runtime(request)
        try:
            body = await _read_json(request, 8192)
        except RequestError as exc:
            return error_response(400, str(exc), "invalid_request_error", exc.code)
        if not isinstance(body, dict):
            return error_response(400, "body must be a JSON object", "invalid_request_error", "invalid_request")
        try:
            decided = rt.ledger.decide_approval(approval_id, str(body.get("decision", "")), decided_by="api", note=str(body.get("note", "")))
        except ApprovalError as exc:
            status = 404 if exc.code == "not_found" else 409 if exc.code == "not_pending" else 400
            return error_response(status, str(exc), "invalid_request_error", exc.code)
        return JSONResponse(decided)

    @app.post("/v1/tools/preview")
    async def tools_preview(request: Request) -> Response:
        if (refusal := _require(request, "api")) is not None:
            return refusal
        try:
            body = await _read_json(request, 65536)
        except RequestError as exc:
            return error_response(400, str(exc), "invalid_request_error", exc.code)
        if not isinstance(body, dict) or not isinstance(body.get("name"), str) or not body["name"]:
            return error_response(400, "body must be an object with a string 'name' (and optional 'arguments')", "invalid_request_error", "invalid_request")
        return JSONResponse(preview(evaluate_tool_call(body["name"], body.get("arguments"))))

    # ------------------------------------------------------------------ read-only report page

    register_ui(app)

    # ------------------------------------------------------------------ MCP

    @app.api_route("/mcp", methods=["GET", "DELETE"])
    async def mcp_unsupported(request: Request) -> Response:
        if (refusal := _require(request, "mcp")) is not None:
            return refusal
        # Stateless, JSON-only server: no SSE stream to open and no session to delete.
        return Response(status_code=405, headers={"Allow": "POST"})

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> Response:
        rt = _runtime(request)
        origin = request.headers.get("origin")
        if origin is not None and origin.rstrip("/") not in rt.settings.allowed_origins:
            return error_response(403, "cross-origin requests are not accepted", "authentication_error", "origin_not_allowed")
        if (refusal := _require(request, "mcp")) is not None:
            return refusal
        try:
            payload = await _read_json(request, rt.settings.max_body_bytes)
        except RequestError as exc:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}, status_code=400)
        reply = handle_mcp_payload(payload, rt.ledger, rt.settings)
        if reply is None:
            return Response(status_code=202)
        return JSONResponse(reply)

    return app
