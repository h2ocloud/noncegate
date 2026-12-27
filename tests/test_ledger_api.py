"""Query, replay and verify the decision ledger through the HTTP API."""

from __future__ import annotations

import sqlite3

from .conftest import chat
from .test_proxy import INJECTED_PAGE, conversation_with_tool_result


def seed(client) -> dict[str, str]:
    ids = {}
    ids["clean"] = chat(client, "hello").headers["x-guardrail-event"]
    ids["blocked"] = chat(client, conversation_with_tool_result(INJECTED_PAGE)).headers["x-guardrail-event"]
    ids["secret"] = chat(client, "creds", model="mock-secret").headers["x-guardrail-event"]
    ids["tool"] = chat(client, "wipe", model="mock-tool-rm").headers["x-guardrail-event"]
    return ids


def test_list_is_newest_first_and_summarises_without_bodies(client, auth) -> None:
    ids = seed(client)
    body = client.get("/v1/ledger", headers=auth).json()
    assert body["object"] == "list"
    assert [e["id"] for e in body["data"]] == [int(ids[k]) for k in ("tool", "secret", "blocked", "clean")]
    first = body["data"][0]
    assert "request" not in first and "response" not in first
    assert first["verdict"] == "tool_blocked" and first["tool_decisions"] == [{"name": "run_shell", "decision": "deny"}]


def test_list_filters_by_verdict_rule_tool_and_model(client, auth) -> None:
    ids = seed(client)

    def got(query: str) -> list[int]:
        r = client.get(f"/v1/ledger?{query}", headers=auth)
        assert r.status_code == 200, r.text
        return [e["id"] for e in r.json()["data"]]

    assert got("verdict=blocked") == [int(ids["blocked"])]
    assert got("rule=ignore_previous") == [int(ids["blocked"])]
    assert got("rule=fs.rm_critical") == [int(ids["tool"])]
    assert got("rule=redact:openai_key") == [int(ids["secret"])]
    assert got("tool=run_shell") == [int(ids["tool"])]
    assert got("model=mock-secret") == [int(ids["secret"])]
    assert got("since=1h") and got("since=2999-01-01T00:00:00Z") == []
    assert len(got("limit=2")) == 2
    page = client.get("/v1/ledger?limit=2", headers=auth).json()
    assert page["next_before_id"] == int(ids["secret"])
    assert got(f"limit=2&before_id={page['next_before_id']}") == [int(ids["blocked"]), int(ids["clean"])]


def test_bad_query_parameters_are_400_not_500(client, auth) -> None:
    assert client.get("/v1/ledger?since=yesterday", headers=auth).status_code == 400
    assert client.get("/v1/ledger?limit=0", headers=auth).status_code == 422
    assert client.get("/v1/approvals?status=bogus", headers=auth).status_code == 400
    assert client.get("/v1/ledger/not-a-number", headers=auth).status_code == 422
    assert client.get("/v1/ledger/424242", headers=auth).status_code == 404


def test_event_detail_includes_hits_tool_calls_and_bodies(client, auth) -> None:
    ids = seed(client)
    full = client.get(f"/v1/ledger/{ids['tool']}", headers=auth).json()
    assert full["request"]["messages"][0]["content"] == "wipe" and full["response"]["choices"][0]["message"]["content"].startswith("⚠️")
    lean = client.get(f"/v1/ledger/{ids['tool']}?bodies=false", headers=auth).json()
    assert "request" not in lean and "arguments" not in lean["tool_calls"][0]


def test_replay_lists_the_steps_in_order(client, auth) -> None:
    ids = seed(client)
    replay = client.get(f"/v1/ledger/{ids['tool']}/replay", headers=auth).json()
    assert [s["phase"] for s in replay["steps"]] == ["received", "request_guard", "upstream", "response_guard", "tool_gate", "delivered"]
    assert [s["step"] for s in replay["steps"]] == [1, 2, 3, 4, 5, 6]
    gate = next(s for s in replay["steps"] if s["phase"] == "tool_gate")["detail"]["calls"][0]
    assert gate["name"] == "run_shell" and gate["decision"] == "deny" and gate["rules"] == ["fs.rm_critical"]
    assert replay["steps"][-1]["detail"] == {"verdict": "tool_blocked", "http_status": 200}
    assert "request" in replay and "response" in replay and "reevaluation" not in replay

    blocked = client.get(f"/v1/ledger/{ids['blocked']}/replay", headers=auth).json()
    assert [s["phase"] for s in blocked["steps"]] == ["received", "request_guard", "delivered"], "a blocked request never reached the model"
    guard = blocked["steps"][1]["detail"]
    assert guard["blocked"] is True and any(h["kind"] == "ignore_previous" for h in guard["hits"])

    secret = client.get(f"/v1/ledger/{ids['secret']}/replay", headers=auth).json()
    redactions = next(s for s in secret["steps"] if s["phase"] == "response_guard")["detail"]["redactions"]
    assert redactions["openai_key"] == 1


def test_reevaluating_an_unchanged_event_reports_no_change(client, auth) -> None:
    ids = seed(client)
    for key in ids:
        r = client.get(f"/v1/ledger/{ids[key]}/replay?reevaluate=true", headers=auth).json()["reevaluation"]
        assert r["changed"] is False, (key, r)
    tool = client.get(f"/v1/ledger/{ids['tool']}/replay?reevaluate=true", headers=auth).json()["reevaluation"]
    assert tool["tool_calls"] == [{"name": "run_shell", "recorded": "deny", "now": "deny", "rules_now": ["fs.rm_critical"], "changed": False}]
    blocked = client.get(f"/v1/ledger/{ids['blocked']}/replay?reevaluate=true", headers=auth).json()["reevaluation"]
    assert blocked["request"]["now_blocked"] is True


def test_reevaluating_against_a_stricter_policy_shows_the_difference(make_client, make_settings, auth, upstream) -> None:
    """Replay is how a rule change is tested against yesterday's traffic."""
    lenient = make_client(on_untrusted_injection="flag")
    r = chat(lenient, conversation_with_tool_result(INJECTED_PAGE))
    assert r.status_code == 200
    event_id = r.headers["x-guardrail-event"]
    before = lenient.get(f"/v1/ledger/{event_id}/replay?reevaluate=true", headers=auth).json()["reevaluation"]
    assert before["changed"] is False
    # Same ledger file, strict policy: the stored request would now be refused.
    strict = make_client(ledger_path=lenient.app.state.runtime.settings.ledger_path, on_untrusted_injection="block")
    after = strict.get(f"/v1/ledger/{event_id}/replay?reevaluate=true", headers=auth).json()["reevaluation"]
    assert after["changed"] is True and after["request"]["now_blocked"] is True and after["request"]["changed"] is True


def test_reevaluate_needs_stored_bodies(make_client, auth) -> None:
    c = make_client(ledger_store_bodies=False)
    event_id = chat(c, "hello").headers["x-guardrail-event"]
    r = c.get(f"/v1/ledger/{event_id}/replay?reevaluate=true", headers=auth).json()
    assert r["reevaluation"]["changed"] is None and "not stored" in r["reevaluation"]["error"]
    assert "request" in r and r["request"] is None
    assert c.get(f"/v1/ledger/{event_id}", headers=auth).json()["verdict"] == "allowed", "decisions are kept even when bodies are not"


def test_chain_verification_over_http_and_tamper_detection(client, auth) -> None:
    ids = seed(client)
    ok = client.get("/v1/ledger/verify", headers=auth).json()
    assert ok == {"ok": True, "checked": 4, "first_bad_id": None, "reason": None}
    con = sqlite3.connect(client.app.state.runtime.ledger.path)
    con.execute("UPDATE events SET verdict='allowed' WHERE id=?", (ids["blocked"],))
    con.commit()
    con.close()
    bad = client.get("/v1/ledger/verify", headers=auth).json()
    assert bad["ok"] is False and bad["first_bad_id"] == int(ids["blocked"])


def test_tool_preview_endpoint_is_a_dry_run(client, auth) -> None:
    r = client.post("/v1/tools/preview", json={"name": "run_shell", "arguments": {"command": "rm -rf ~"}}, headers=auth)
    assert r.status_code == 200
    p = r.json()
    assert p["dry_run"] is True and p["executed"] is False and p["decision"] == "deny"
    assert client.get("/v1/approvals", headers=auth).json()["data"] == []
    assert client.get("/v1/ledger", headers=auth).json()["data"] == [], "a preview is not a ledger event"
    ok = client.post("/v1/tools/preview", json={"name": "get_weather", "arguments": {"city": "Taipei"}}, headers=auth).json()
    assert ok["decision"] == "allow"
    assert client.post("/v1/tools/preview", json={"arguments": {}}, headers=auth).status_code == 400
    assert client.post("/v1/tools/preview", content=b"nope", headers=auth).status_code == 400
