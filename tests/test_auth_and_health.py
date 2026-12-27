"""Bearer authentication is fail-closed on every endpoint but /healthz; /healthz tells the truth."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from .conftest import API_TOKEN, MCP_TOKEN

API_ROUTES = [
    ("POST", "/v1/chat/completions", {"model": "mock-echo", "messages": [{"role": "user", "content": "hi"}]}),
    ("GET", "/v1/models", None),
    ("GET", "/v1/ledger", None),
    ("GET", "/v1/ledger/verify", None),
    ("GET", "/v1/ledger/1", None),
    ("GET", "/v1/ledger/1/replay", None),
    ("GET", "/v1/approvals", None),
    ("POST", "/v1/approvals/1/decision", {"decision": "approve"}),
    ("POST", "/v1/tools/preview", {"name": "get_weather"}),
]
MCP_CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


def call(client: TestClient, method: str, path: str, body, headers=None):
    return client.request(method, path, json=body, headers=headers or {})


@pytest.mark.parametrize(("method", "path", "body"), API_ROUTES)
def test_no_token_is_refused(client: TestClient, upstream, method, path, body) -> None:
    r = call(client, method, path, body)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"
    assert r.json()["error"]["code"] == "missing_token"
    assert upstream.state.requests == [], "a refused request must never reach the model"


@pytest.mark.parametrize(("method", "path", "body"), API_ROUTES)
@pytest.mark.parametrize("header", [f"Bearer {'w' * 32}", f"Bearer {API_TOKEN}x", f"bearer {API_TOKEN[:-1]}", API_TOKEN, "Basic dXNlcjpwYXNz", "Bearer", "Bearer  "])
def test_wrong_or_malformed_token_is_refused(client: TestClient, upstream, method, path, body, header) -> None:
    r = call(client, method, path, body, {"Authorization": header})
    assert r.status_code == 401
    assert r.json()["error"]["type"] == "authentication_error"
    assert upstream.state.requests == []


@pytest.mark.parametrize(("method", "path", "body"), API_ROUTES)
def test_the_mcp_token_does_not_open_the_api(client: TestClient, method, path, body) -> None:
    assert call(client, method, path, body, {"Authorization": f"Bearer {MCP_TOKEN}"}).status_code == 401


@pytest.mark.parametrize("token", ["", "short", "change-me-change-me-change-me", "your-token-here-0123456789", "password-password-password"])
@pytest.mark.parametrize(("method", "path", "body"), API_ROUTES)
def test_no_usable_token_configured_refuses_everything(make_client: Callable[..., TestClient], upstream, method, path, body, token) -> None:
    c = make_client(api_token=token)
    # Even the "right" header for whatever string was configured is refused: an empty or
    # placeholder token must never become a password.
    for header in ({}, {"Authorization": f"Bearer {token}"}, {"Authorization": "Bearer "}):
        r = call(c, method, path, body, header)
        assert r.status_code == 503, (token, header)
        assert r.json()["error"]["code"] == "auth_not_configured"
    assert upstream.state.requests == []


def test_the_right_token_is_accepted_and_is_not_echoed(client: TestClient, auth) -> None:
    r = client.get("/v1/ledger", headers=auth)
    assert r.status_code == 200
    assert API_TOKEN not in r.text


@pytest.mark.parametrize("headers", [{}, {"Authorization": f"Bearer {'n' * 32}"}, {"Authorization": f"Bearer {API_TOKEN}"}])
def test_mcp_refuses_without_its_own_token(client: TestClient, headers) -> None:
    r = client.post("/mcp", json=MCP_CALL, headers=headers)
    assert r.status_code == 401


def test_mcp_with_no_mcp_token_configured_refuses_even_the_api_token(make_client: Callable[..., TestClient]) -> None:
    c = make_client(mcp_token="")
    for headers in ({}, {"Authorization": f"Bearer {API_TOKEN}"}, {"Authorization": "Bearer "}):
        r = c.post("/mcp", json=MCP_CALL, headers=headers)
        assert r.status_code == 503 and r.json()["error"]["code"] == "auth_not_configured"


# ---- health -------------------------------------------------------------------------


def test_healthz_is_open_and_ok_when_configured(client: TestClient) -> None:
    r = client.get("/healthz")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["ledger"] == "ok"
    assert body["api_auth"] == "configured" and body["upstream"] == "configured"
    assert set(body) == {"status", "version", "ledger", "api_auth", "mcp_auth", "upstream"}
    assert API_TOKEN not in r.text and MCP_TOKEN not in r.text


def test_healthz_does_not_contact_the_upstream(client: TestClient, upstream) -> None:
    client.get("/healthz")
    assert upstream.state.requests == []


def test_healthz_reports_a_misconfigured_install(make_client: Callable[..., TestClient]) -> None:
    r = make_client(api_token="", upstream_base_url="").get("/healthz")
    assert r.status_code == 503
    assert r.json()["status"] == "misconfigured" and r.json()["api_auth"] == "missing" and r.json()["upstream"] == "missing"


def test_no_unauthenticated_docs_or_schema(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
