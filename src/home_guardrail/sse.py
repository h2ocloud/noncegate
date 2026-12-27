"""Replay a finished chat completion as an OpenAI-style ``text/event-stream``.

The guardrail asks the upstream for the *whole* reply (see README, "Streaming"):
a secret can span many token chunks, and a dangerous tool call must be judged
complete. Once the reply is guarded, clients that asked for ``stream: true`` get
it back in the chunk format they expect.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from typing import Any

__all__ = ["sse_events"]


def _frame(obj: dict[str, Any]) -> str:
    return f"data: {json.dumps(obj, ensure_ascii=False, separators=(',', ':'))}\n\n"


def _pieces(text: str, size: int) -> Iterator[str]:
    for i in range(0, len(text), size):
        yield text[i : i + size]


def sse_events(delivered: dict[str, Any], *, include_usage: bool = False, piece_chars: int = 64) -> Iterator[str]:
    base = {
        "id": delivered.get("id") or "chatcmpl-guardrail",
        "object": "chat.completion.chunk",
        "created": delivered.get("created") or int(time.time()),
        "model": delivered.get("model") or "",
    }

    def chunk(index: int, delta: dict[str, Any], finish: str | None = None) -> str:
        return _frame({**base, "choices": [{"index": index, "delta": delta, "finish_reason": finish}]})

    for position, choice in enumerate(delivered.get("choices") or []):
        index = choice.get("index", position) if isinstance(choice, dict) else position
        msg = choice.get("message") if isinstance(choice, dict) and isinstance(choice.get("message"), dict) else {}
        yield chunk(index, {"role": msg.get("role", "assistant")})
        for field in ("reasoning_content", "content"):
            value = msg.get(field)
            if isinstance(value, str) and value:
                for piece in _pieces(value, piece_chars):
                    yield chunk(index, {field: piece})
        for k, call in enumerate(msg.get("tool_calls") or []):
            fn = call.get("function") or {}
            yield chunk(index, {"tool_calls": [{"index": k, "id": call.get("id", ""), "type": call.get("type", "function"), "function": {"name": fn.get("name", ""), "arguments": ""}}]})
            args = fn.get("arguments")
            args = args if isinstance(args, str) else json.dumps(args or {}, ensure_ascii=False)
            for piece in _pieces(args, piece_chars):
                yield chunk(index, {"tool_calls": [{"index": k, "function": {"arguments": piece}}]})
        yield chunk(index, {}, choice.get("finish_reason") or "stop" if isinstance(choice, dict) else "stop")
    if include_usage and isinstance(delivered.get("usage"), dict):
        yield _frame({**base, "choices": [], "usage": delivered["usage"]})
    yield "data: [DONE]\n\n"
