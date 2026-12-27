"""The upstream, OpenAI-compatible model server (typically a local LLM).

The base URL and key come from the environment only. They are never taken from a
request, so a client cannot point the guardrail at another host (no SSRF), and the
client's own ``Authorization`` header is never forwarded: the upstream sees the
upstream key and nothing else. Redirects are not followed, so the upstream key
cannot be sent to a host the upstream redirected to.
"""

from __future__ import annotations

from typing import Any

import httpx

from .config import Settings
from .redact import redact_text

__all__ = ["Upstream", "UpstreamError"]

_MAX_UPSTREAM_BYTES = 32 * 1024 * 1024


class UpstreamError(Exception):
    """The upstream failed, was unreachable or answered something unusable."""

    def __init__(self, status: int, code: str, message: str, upstream_status: int | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.upstream_status = upstream_status


def _snippet(resp: httpx.Response) -> str:
    text = resp.text[:300].replace("\n", " ")
    return redact_text(text)[0]


class Upstream:
    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None) -> None:
        self._base = settings.upstream_base_url.rstrip("/")
        headers = {"Accept": "application/json", "User-Agent": "local-llm-guardrail"}
        if settings.upstream_api_key:
            headers["Authorization"] = f"Bearer {settings.upstream_api_key}"
        timeout = httpx.Timeout(connect=10.0, read=settings.upstream_timeout_s, write=30.0, pool=10.0)
        self._client = client or httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=False)
        self._owns_client = client is None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _request(self, method: str, path: str, json_body: Any = None) -> Any:
        if not self._base:
            raise UpstreamError(503, "upstream_not_configured", "UPSTREAM_LLM_BASE_URL is not set")
        try:
            resp = await self._client.request(method, f"{self._base}{path}", json=json_body)
        except httpx.TimeoutException as exc:
            raise UpstreamError(504, "upstream_timeout", "the upstream model did not answer in time") from exc
        except httpx.HTTPError as exc:
            raise UpstreamError(502, "upstream_unreachable", f"cannot reach the upstream model server ({type(exc).__name__})") from exc
        if len(resp.content) > _MAX_UPSTREAM_BYTES:
            raise UpstreamError(502, "upstream_too_large", "the upstream reply exceeds the size limit", resp.status_code)
        if resp.status_code >= 400:
            # Client errors (bad model name, context too long) are the caller's to see; server errors are ours.
            status = resp.status_code if resp.status_code < 500 else 502
            raise UpstreamError(status, "upstream_error", f"upstream answered HTTP {resp.status_code}: {_snippet(resp)}", resp.status_code)
        try:
            return resp.json()
        except ValueError as exc:
            raise UpstreamError(502, "upstream_invalid_json", "the upstream reply is not valid JSON", resp.status_code) from exc

    async def chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = await self._request("POST", "/chat/completions", payload)
        if not isinstance(data, dict):
            raise UpstreamError(502, "upstream_invalid_json", "the upstream reply is not a JSON object")
        return data

    async def models(self) -> Any:
        return await self._request("GET", "/models")
