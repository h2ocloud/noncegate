"""The guardrail pipeline: what happens to a request before it reaches the model,
and to a reply before it reaches the client.

Request side (:func:`guard_request`)
    1. Validate the shape. Anything the proxy does not understand is refused, not forwarded.
    2. Decide which messages are *untrusted*: every ``role: tool`` message, and any
       message the client marked ``"untrusted": true`` (a retrieved document, a web page).
       ``system``/``developer`` text is the operator's own and is not scanned; text the
       user typed is scanned but trusted.
    3. Scan with the ported :class:`PromptInjectionGuard`. A high-severity hit in
       untrusted content is acted on per ``GUARDRAIL_ON_UNTRUSTED_INJECTION``:
       ``block`` (default) refuses the request, ``degrade`` strips the tool list for this
       turn (the upstream "demote to L0"), ``flag`` only records it.
    4. Fence every untrusted body in a per-request random nonce and add the standing
       rule telling the model that fenced text is data.
    5. Scan tool *definitions* too: a poisoned tool description is an injection channel.

Response side (:func:`guard_response`)
    1. Mask secrets and personal identifiers in the model's text.
    2. Judge each proposed tool call (:mod:`home_guardrail.toolgate`); remove the ones that
       are denied, and the ones that need a human approval that has not been given.
       The client never sees a call it must not run.

Both functions are free of I/O except for the optional approvals backend, so the same
code re-evaluates a stored event against today's rules (:func:`reevaluate`).
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Protocol

from .config import Settings
from .hardening import extra_signals
from .ledger import HitRecord, ToolCallRecord
from .prompting.envelope import EvidenceEnvelope, PromptInjectionGuard, make_nonce, system_rule
from .redact import RedactionReport, redact_text, redact_value
from .toolgate import ALLOW, APPROVAL, DENY, ToolDecision, describe, evaluate_tool_call

__all__ = [
    "ApprovalBackend",
    "RequestError",
    "RequestOutcome",
    "ResponseOutcome",
    "guard_request",
    "guard_response",
    "reevaluate",
]

_ROLES = frozenset({"system", "developer", "user", "assistant", "tool", "function"})
_TOOL_FIELDS = ("tools", "functions", "tool_choice", "function_call")
_TEXT_FIELDS = ("content", "reasoning_content", "reasoning")


class RequestError(ValueError):
    """The request is malformed; ``code`` goes into the OpenAI-style error body."""

    def __init__(self, message: str, code: str = "invalid_request") -> None:
        super().__init__(message)
        self.code = code


class ApprovalBackend(Protocol):
    """What the response guard needs from the ledger to honour human approvals."""

    def consume_approval(self, tool_name: str, args_sha256: str) -> int | None: ...

    def create_approval(self, *, event_id: int | None, tool_name: str, args_sha256: str, preview: str, rules: list[dict[str, Any]], ttl_s: int) -> int: ...


def _sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()).hexdigest()


# =========================================================================== request side


@dataclass
class RequestOutcome:
    blocked: bool
    forwarded: dict[str, Any] | None
    hits: list[HitRecord] = field(default_factory=list)
    block_kinds: list[str] = field(default_factory=list)
    block_message: str = ""
    nonce_fp: str | None = None
    fenced_parts: int = 0
    degraded: bool = False
    truncated_parts: int = 0
    model: str | None = None
    stream: bool = False
    #: The request as received, with secrets masked. Safe to store.
    stored_request: Any = None
    request_sha256: str = ""
    stream_include_usage: bool = False

    @property
    def modified(self) -> bool:
        return self.fenced_parts > 0 or self.degraded


def _text_parts(content: Any) -> list[tuple[int | None, str]]:
    """``(part index or None, text)`` for each text segment of a message's content."""
    if isinstance(content, str):
        return [(None, content)]
    if isinstance(content, list):
        return [(i, p["text"]) for i, p in enumerate(content) if isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str)]
    return []


def _description_texts(node: Any, path: str = "$", _depth: int = 0) -> list[tuple[str, str]]:
    """Every ``description`` string in a tool definition, with its path."""
    out: list[tuple[str, str]] = []
    if _depth > 8:
        return out
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "description" and isinstance(v, str):
                out.append((f"{path}.description", v))
            else:
                out.extend(_description_texts(v, f"{path}.{k}", _depth + 1))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out.extend(_description_texts(v, f"{path}[{i}]", _depth + 1))
    return out


def _action_for(severity: str, mode: str) -> str:
    if severity != "high":
        return "recorded"
    return {"block": "blocked", "degrade": "degraded", "flag": "flagged", "ignore": "ignored"}[mode]


def guard_request(body: Any, settings: Settings) -> RequestOutcome:
    """Scan, fence and (if needed) refuse one chat-completions request. Raises :class:`RequestError` if malformed."""
    if not isinstance(body, dict):
        raise RequestError("request body must be a JSON object")
    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        raise RequestError("'messages' must be a non-empty array", "invalid_messages")
    model = body.get("model")
    if model is not None and not isinstance(model, str):
        raise RequestError("'model' must be a string", "invalid_model")
    for i, msg in enumerate(messages):
        if not isinstance(msg, dict) or msg.get("role") not in _ROLES:
            raise RequestError(f"messages[{i}] must be an object with a role in {sorted(_ROLES)}", "invalid_messages")

    stored, _ = redact_value(copy.deepcopy(body))
    scanner = PromptInjectionGuard()
    nonce = make_nonce()
    outcome = RequestOutcome(
        blocked=False,
        forwarded=None,
        nonce_fp=hashlib.sha256(nonce.encode()).hexdigest()[:12],
        model=model,
        stream=bool(body.get("stream")),
        stored_request=stored,
        request_sha256=_sha(stored),
        stream_include_usage=bool((body.get("stream_options") or {}).get("include_usage")) if isinstance(body.get("stream_options"), dict) else False,
    )
    block_kinds: dict[str, None] = {}
    new_messages: list[dict[str, Any]] = []

    def judge(text: str, source: str, *, untrusted: bool) -> None:
        mode = settings.on_untrusted_injection if untrusted else settings.on_user_injection
        signals = [(s.kind, s.severity, s.excerpt) for s in scanner.scan(text).signals]
        if settings.extra_rules:
            seen = {kind for kind, _, _ in signals}
            signals += [(x.kind, x.severity, x.excerpt) for x in extra_signals(text, scanner) if x.kind not in seen]
        for kind, severity, excerpt in signals:
            action = _action_for(severity, mode)
            outcome.hits.append(HitRecord("request", kind, severity, source, action, redact_text(excerpt)[0]))
            if action == "blocked":
                block_kinds.setdefault(f"{kind} ({source})")
            elif action == "degraded":
                outcome.degraded = True

    for i, original in enumerate(messages):
        msg = dict(original)
        role = msg["role"]
        flagged_untrusted = msg.pop("untrusted", False) is True  # a proxy extension; never forwarded
        untrusted = role in ("tool", "function") or flagged_untrusted
        source = f"messages[{i}]:{role}" + (":untrusted" if untrusted and role not in ("tool", "function") else "")

        if role == "assistant" or (role in ("system", "developer") and not untrusted):
            new_messages.append(msg)
            continue

        content = msg.get("content")
        parts = _text_parts(content)
        if untrusted and content is not None and not parts and not isinstance(content, list):
            # A tool that returned a JSON object instead of a string: fence its text form.
            parts = [(None, json.dumps(content, ensure_ascii=False, default=str))]
            content = parts[0][1]
        for _, text in parts:
            judge(text, source, untrusted=untrusted)
            if untrusted and len(text) > settings.max_untrusted_chars:
                outcome.truncated_parts += 1
                outcome.hits.append(HitRecord("request", "untrusted_truncated", "low", source, "recorded", f"{len(text)} chars > {settings.max_untrusted_chars}"))

        if untrusted and parts:
            def fence(text: str, _role: str = role) -> str:
                return EvidenceEnvelope.wrap(text, nonce=nonce, source=_role, max_body_chars=settings.max_untrusted_chars).render()

            if isinstance(content, str):
                msg["content"] = fence(content)
                outcome.fenced_parts += 1
            elif isinstance(content, list):
                new_parts = copy.deepcopy(content)
                for idx, text in parts:
                    assert idx is not None
                    new_parts[idx]["text"] = fence(text)
                    outcome.fenced_parts += 1
                msg["content"] = new_parts
        new_messages.append(msg)

    # Tool definitions are text a third party wrote (an MCP server's descriptions) and the model obeys them.
    for j, tool in enumerate(body.get("tools") or []):
        for path, text in _description_texts(tool):
            judge(text, f"tools[{j}]{path[1:]}", untrusted=True)
    for j, fn in enumerate(body.get("functions") or []):
        for path, text in _description_texts(fn):
            judge(text, f"functions[{j}]{path[1:]}", untrusted=True)

    if block_kinds:
        outcome.blocked = True
        outcome.block_kinds = list(block_kinds)
        outcome.block_message = (
            "Request blocked by the Local LLM Guardrail: possible prompt injection in untrusted content "
            f"[{'; '.join(outcome.block_kinds[:5])}]. The model was not called."
        )
        return outcome

    if outcome.fenced_parts:
        rule = system_rule(nonce, tool_results_fenced=True)
        first = new_messages[0]
        if first.get("role") in ("system", "developer") and isinstance(first.get("content"), str):
            new_messages[0] = {**first, "content": f"{rule}\n\n{first['content']}"}
        else:
            new_messages.insert(0, {"role": "system", "content": rule})

    forwarded = {k: v for k, v in body.items() if k != "messages"}
    forwarded["messages"] = new_messages
    forwarded["stream"] = False  # the guard needs the whole reply; see README "Streaming"
    forwarded.pop("stream_options", None)
    if outcome.degraded:
        for name in _TOOL_FIELDS:
            forwarded.pop(name, None)
    outcome.forwarded = forwarded
    return outcome


# =========================================================================== response side


@dataclass
class ResponseOutcome:
    delivered: dict[str, Any]
    redactions: RedactionReport = field(default_factory=RedactionReport)
    hits: list[HitRecord] = field(default_factory=list)
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    blocked_tools: int = 0
    held_tools: int = 0
    approvals_created: list[int] = field(default_factory=list)

    @property
    def modified(self) -> bool:
        return bool(self.redactions) or self.blocked_tools > 0 or self.held_tools > 0


def _notice(decision: ToolDecision, approval_id: int | None) -> str:
    rules = ", ".join(decision.rule_ids) or "-"
    if decision.decision == DENY:
        return f"⚠️ [Guardrail] 已攔截工具呼叫 / blocked tool call `{decision.name}` (rules: {rules}). Dry-run: {describe(decision)}. 此類呼叫不可核准 / it cannot be approved."
    return (
        f"⏸ [Guardrail] 工具呼叫 `{decision.name}` 待人工核准 / held for approval #{approval_id} (rules: {rules}). Dry-run: {describe(decision)}. "
        f'核准 / approve: POST /v1/approvals/{approval_id}/decision {{"decision":"approve"}}，然後請模型重新發出完全相同的呼叫 / then ask the model to repeat the identical call.'
    )


def _call_fields(call: Any) -> tuple[str, Any, str]:
    fn = call.get("function") if isinstance(call, dict) else None
    fn = fn if isinstance(fn, dict) else {}
    name = fn.get("name") if isinstance(fn.get("name"), str) else (call.get("name") if isinstance(call, dict) and isinstance(call.get("name"), str) else "")
    call_id = call.get("id") if isinstance(call, dict) and isinstance(call.get("id"), str) else ""
    return name, fn.get("arguments", call.get("arguments") if isinstance(call, dict) else None), call_id


def guard_response(upstream: Any, settings: Settings, approvals: ApprovalBackend | None = None) -> ResponseOutcome:
    """Redact secrets and gate tool calls in an upstream chat-completion reply.

    ``approvals=None`` is the dry-run mode used for re-evaluation: nothing is consumed
    or created, and an approval-tier call is simply reported as held.
    """
    delivered = copy.deepcopy(upstream) if isinstance(upstream, dict) else {"raw": upstream}
    outcome = ResponseOutcome(delivered=delivered)
    choices = delivered.get("choices")
    if not isinstance(choices, list):
        return outcome

    for ci, choice in enumerate(choices):
        msg = choice.get("message") if isinstance(choice, dict) else None
        if not isinstance(msg, dict):
            continue

        # ---- secrets and personal identifiers in text --------------------------------
        for name in _TEXT_FIELDS:
            value = msg.get(name)
            source = f"choices[{ci}].message.{name}"
            if isinstance(value, str):
                masked, report = redact_text(value)
                msg[name] = masked
            elif isinstance(value, list):
                report = RedactionReport()
                for part in value:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        part["text"], sub = redact_text(part["text"])
                        report.merge(sub)
            else:
                continue
            outcome.redactions.merge(report)
            for kind, n in report.as_dict().items():
                outcome.hits.append(HitRecord("response", f"redact:{kind}", "medium", source, "redacted", f"{n} match(es)"))

        # ---- tool calls --------------------------------------------------------------
        notices: list[str] = []
        calls = msg.get("tool_calls") if isinstance(msg.get("tool_calls"), list) else []
        kept: list[Any] = []
        for cj, call in enumerate(calls):
            name, raw_args, call_id = _call_fields(call)
            if _judge_call(name, raw_args, call_id, f"choices[{ci}].message.tool_calls[{cj}]:{name}", settings, approvals, outcome, notices):
                kept.append(call)
        if calls:
            if kept:
                msg["tool_calls"] = kept
            else:
                msg.pop("tool_calls", None)

        legacy = msg.get("function_call")
        legacy_kept = True
        if isinstance(legacy, dict):
            name = legacy.get("name") if isinstance(legacy.get("name"), str) else ""
            legacy_kept = _judge_call(name, legacy.get("arguments"), "", f"choices[{ci}].message.function_call:{name}", settings, approvals, outcome, notices)
            if not legacy_kept:
                msg.pop("function_call", None)

        if notices:
            existing = msg.get("content")
            text = "\n\n".join(notices)
            msg["content"] = f"{existing}\n\n{text}" if isinstance(existing, str) and existing.strip() else text
            if not msg.get("tool_calls") and not msg.get("function_call") and choice.get("finish_reason") in ("tool_calls", "function_call"):
                choice["finish_reason"] = "stop"
    return outcome


def _judge_call(
    name: str,
    raw_args: Any,
    call_id: str,
    source: str,
    settings: Settings,
    approvals: ApprovalBackend | None,
    outcome: ResponseOutcome,
    notices: list[str],
) -> bool:
    """Gate one call. Returns True to keep it in the reply."""
    decision = evaluate_tool_call(name, raw_args)
    shown_args, _ = redact_value(decision.arguments)
    record = ToolCallRecord(
        name=name or "?",
        args_sha256=decision.args_sha256,
        decision=decision.decision,
        rules=[m.as_dict() for m in decision.matches],
        arguments=shown_args,
        call_id=call_id,
    )
    outcome.tool_calls.append(record)
    for m in decision.matches:
        outcome.hits.append(HitRecord("tool", m.id, "high" if m.tier == "deny" else "medium", source, "blocked" if decision.decision == DENY else "held", m.reason))

    if not name:
        # A call with no usable name cannot be judged, so it does not pass.
        record.decision = DENY
        outcome.blocked_tools += 1
        outcome.hits.append(HitRecord("tool", "tool.unnamed", "high", source, "blocked", "tool call without a function name"))
        notices.append("⚠️ [Guardrail] 已攔截沒有名稱的工具呼叫 / blocked a tool call that has no function name.")
        return False
    if decision.decision == ALLOW:
        return True
    if decision.decision == DENY:
        outcome.blocked_tools += 1
        notices.append(_notice(decision, None))
        return False

    # approval_required
    assert decision.decision == APPROVAL
    if approvals is not None:
        consumed = approvals.consume_approval(decision.name, decision.args_sha256)
        if consumed is not None:
            record.decision = "allow_approved"
            record.approval_id = consumed
            outcome.hits.append(HitRecord("tool", "approval.consumed", "low", source, "passed_approved", f"approval #{consumed}"))
            return True
        approval_id = approvals.create_approval(
            event_id=None,
            tool_name=decision.name,
            args_sha256=decision.args_sha256,
            preview=describe(decision),
            rules=record.rules,
            ttl_s=settings.approval_ttl_s,
        )
        record.approval_id = approval_id
        outcome.approvals_created.append(approval_id)
        outcome.held_tools += 1
        notices.append(_notice(decision, approval_id))
        return False
    outcome.held_tools += 1
    notices.append(_notice(decision, None))
    return False


# =========================================================================== replay


def reevaluate(event: dict[str, Any], settings: Settings) -> dict[str, Any]:
    """Run today's rules over a stored event and compare with what was decided then.

    Needs the stored bodies. The stored request is the *redacted* copy, which is the
    right input: secrets do not change an injection verdict, and nothing sensitive is
    kept on disk. Tool calls are re-judged from their stored (redacted) arguments.
    """
    result: dict[str, Any] = {"changed": False}
    recorded_req = sorted({(h["kind"], h["action"]) for h in event.get("hits", []) if h["phase"] == "request" and h["kind"] != "untrusted_truncated"})
    request = event.get("request")
    if isinstance(request, dict):
        try:
            now = guard_request(request, settings)
            now_hits = sorted({(h.kind, h.action) for h in now.hits if h.kind != "untrusted_truncated"})
            result["request"] = {
                "recorded": [list(x) for x in recorded_req],
                "now": [list(x) for x in now_hits],
                "now_blocked": now.blocked,
                "changed": now_hits != recorded_req,
            }
        except RequestError as exc:
            result["request"] = {"error": str(exc), "changed": True}
        if result["request"]["changed"]:
            result["changed"] = True
    tools = []
    for t in event.get("tool_calls", []):
        if t.get("arguments") is None and t.get("name"):
            tools.append({"name": t["name"], "recorded": t["decision"], "now": None, "changed": False, "note": "arguments not stored"})
            continue
        now_decision = evaluate_tool_call(t["name"], t.get("arguments"))
        recorded = "approval_required" if t["decision"] == "allow_approved" else t["decision"]
        changed = now_decision.decision != recorded
        tools.append({"name": t["name"], "recorded": t["decision"], "now": now_decision.decision, "rules_now": now_decision.rule_ids, "changed": changed})
        result["changed"] = result["changed"] or changed
    result["tool_calls"] = tools
    return result
