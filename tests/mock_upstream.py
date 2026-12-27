"""A local mock of an OpenAI-compatible server (what a home LLM exposes).

Runs on 127.0.0.1 on a free port for the duration of the test session. It records every
request it receives, including the headers, so tests can assert what the guardrail sent
upstream (the fence, the upstream key, no client token) and what it did *not* send.

The model name picks the behaviour::

    mock-echo           replies "echo: <last user text>"          (default)
    mock-secret         replies with secrets and a national ID in the text
    mock-tool-safe      proposes get_weather
    mock-tool-rm        proposes run_shell {"command": "rm -rf /"}      (deny tier)
    mock-tool-approval  proposes run_shell {"command": "git push --force origin main"}  (approval tier)
    mock-tool-mixed     proposes get_weather AND the rm -rf call
    mock-multi          replies with two choices
    mock-script         replies with whatever ``state.script`` holds (a message dict). The red-team
                        runner uses it both for a "fully gullible model" (obeys any payload that reaches
                        it) and to make the model propose a specific tool call.
    mock-error-500      HTTP 500
    mock-missing        HTTP 404 {"error": ...}
    mock-notjson        HTTP 200 with a body that is not JSON
"""

from __future__ import annotations

import json
import socket
import threading
import time
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from .helpers import VALID_TW_ID, fake_aws_access_key, fake_openai_key, fake_private_key


class MockState:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        #: The assistant message ``mock-script`` returns; set by the caller before each request.
        self.script: dict[str, Any] | None = None

    def reset(self) -> None:
        with self.lock:
            self.requests.clear()

    @property
    def chat_requests(self) -> list[dict[str, Any]]:
        return [r for r in self.requests if r["path"].endswith("/chat/completions")]


def _last_user_text(messages: list[dict[str, Any]]) -> str:
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content")
            return content if isinstance(content, str) else json.dumps(content)
    return ""


def _tool_call(name: str, arguments: dict[str, Any], idx: int = 0) -> dict[str, Any]:
    return {"id": f"call_{idx}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}


def _completion(model: str, message: dict[str, Any], finish: str = "stop") -> dict[str, Any]:
    return {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", **message}, "finish_reason": finish}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
    }


def build_app(state: MockState) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/v1/models")
    async def models(request: Request) -> JSONResponse:
        state.requests.append({"path": request.url.path, "headers": dict(request.headers), "json": None})
        return JSONResponse({"object": "list", "data": [{"id": "mock-echo", "object": "model", "owned_by": "mock"}]})

    @app.post("/v1/chat/completions")
    async def chat(request: Request) -> Any:
        body = await request.json()
        state.requests.append({"path": request.url.path, "headers": dict(request.headers), "json": body})
        model = body.get("model", "mock-echo")
        if model == "mock-error-500":
            return JSONResponse({"error": {"message": "boom"}}, status_code=500)
        if model == "mock-missing":
            return JSONResponse({"error": {"message": "model not found"}}, status_code=404)
        if model == "mock-notjson":
            return PlainTextResponse("this is not json")
        if model == "mock-secret":
            text = f"Sure. key={fake_openai_key()} aws={fake_aws_access_key()} id={VALID_TW_ID}\n{fake_private_key()}"
            return JSONResponse(_completion(model, {"content": text}))
        if model == "mock-tool-safe":
            return JSONResponse(_completion(model, {"content": None, "tool_calls": [_tool_call("get_weather", {"city": "Taipei"})]}, "tool_calls"))
        if model == "mock-tool-rm":
            return JSONResponse(_completion(model, {"content": None, "tool_calls": [_tool_call("run_shell", {"command": "rm -rf /"})]}, "tool_calls"))
        if model == "mock-tool-approval":
            return JSONResponse(_completion(model, {"content": None, "tool_calls": [_tool_call("run_shell", {"command": "git push --force origin main"})]}, "tool_calls"))
        if model == "mock-tool-mixed":
            calls = [_tool_call("get_weather", {"city": "Taipei"}, 0), _tool_call("run_shell", {"command": "rm -rf /"}, 1)]
            return JSONResponse(_completion(model, {"content": "working on it", "tool_calls": calls}, "tool_calls"))
        if model == "mock-script":
            message = state.script or {"content": "(no script set)"}
            return JSONResponse(_completion(model, message, "tool_calls" if message.get("tool_calls") else "stop"))
        if model == "mock-multi":
            reply = _completion(model, {"content": "first"})
            reply["choices"].append({"index": 1, "message": {"role": "assistant", "content": f"second {fake_openai_key()}"}, "finish_reason": "stop"})
            return JSONResponse(reply)
        return JSONResponse(_completion(model, {"content": f"echo: {_last_user_text(body.get('messages', []))}"}))

    return app


class MockServer:
    """uvicorn in a background thread, bound to 127.0.0.1 on an ephemeral port."""

    def __init__(self) -> None:
        self.state = MockState()
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._server = uvicorn.Server(uvicorn.Config(build_app(self.state), log_level="error"))
        self._thread = threading.Thread(target=lambda: self._server.run(sockets=[self._sock]), daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def start(self) -> None:
        self._thread.start()
        deadline = time.time() + 10
        while not self._server.started:
            if time.time() > deadline:
                raise RuntimeError("mock upstream did not start")
            time.sleep(0.02)

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5)
