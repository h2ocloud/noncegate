from __future__ import annotations

import secrets
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from home_guardrail.app import create_app
from home_guardrail.config import Settings

from .mock_upstream import MockServer

API_TOKEN = "hg-api-" + secrets.token_hex(16)  # random per run: no token literal in the repository
MCP_TOKEN = "hg-mcp-" + secrets.token_hex(16)
UPSTREAM_KEY = "up-" + secrets.token_hex(16)


@pytest.fixture(scope="session")
def mock_server() -> Iterator[MockServer]:
    server = MockServer()
    server.start()
    yield server
    server.stop()


@pytest.fixture
def upstream(mock_server: MockServer) -> MockServer:
    mock_server.state.reset()
    return mock_server


@pytest.fixture
def make_settings(tmp_path: Path, upstream: MockServer) -> Callable[..., Settings]:
    def factory(**overrides: Any) -> Settings:
        base: dict[str, Any] = {
            "api_token": API_TOKEN,
            "mcp_token": MCP_TOKEN,
            "upstream_base_url": upstream.base_url,
            "upstream_api_key": UPSTREAM_KEY,
            "ledger_path": str(tmp_path / "ledger.sqlite3"),
            "upstream_timeout_s": 10.0,
        }
        base.update(overrides)
        return Settings(**base)

    return factory


@pytest.fixture
def make_client(make_settings: Callable[..., Settings]) -> Iterator[Callable[..., TestClient]]:
    stack = ExitStack()

    def factory(**overrides: Any) -> TestClient:
        return stack.enter_context(TestClient(create_app(make_settings(**overrides))))

    yield factory
    stack.close()


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client()


@pytest.fixture
def auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {API_TOKEN}"}


@pytest.fixture
def mcp_auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {MCP_TOKEN}"}


def chat(client: TestClient, messages: list[dict[str, Any]] | str, *, model: str = "mock-echo", headers: dict[str, str] | None = None, **extra: Any):
    """POST /v1/chat/completions with the API token unless ``headers`` says otherwise."""
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    return client.post(
        "/v1/chat/completions",
        json={"model": model, "messages": messages, **extra},
        headers=headers if headers is not None else {"Authorization": f"Bearer {API_TOKEN}"},
    )
