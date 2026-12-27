//! Query, replay and verify the decision ledger through the HTTP API
//! (ported from the Python `tests/test_ledger_api.py`).

mod common;
use common::*;
use serde_json::{json, Value};
use std::collections::HashMap;

fn seed(g: &Guard) -> HashMap<&'static str, i64> {
    let mut ids = HashMap::new();
    ids.insert("clean", g.say("hello").event_id());
    ids.insert("blocked", g.chat(conversation_with_tool_result(INJECTED_PAGE), "mock-echo", json!({})).event_id());
    ids.insert("secret", g.chat(json!("creds"), "mock-secret", json!({})).event_id());
    ids.insert("tool", g.chat(json!("wipe"), "mock-tool-rm", json!({})).event_id());
    ids
}

fn got(g: &Guard, query: &str) -> Vec<i64> {
    let r = g.get(&format!("/v1/ledger?{query}"));
    assert_eq!(r.status, 200, "{}", r.text());
    r.json()["data"].as_array().unwrap().iter().map(|e| e["id"].as_i64().unwrap()).collect()
}

#[test]
fn list_is_newest_first_and_summarises_without_bodies() {
    let g = guard();
    let ids = seed(&g);
    let body = g.get("/v1/ledger").json();
    assert_eq!(body["object"], "list");
    let order: Vec<i64> = body["data"].as_array().unwrap().iter().map(|e| e["id"].as_i64().unwrap()).collect();
    assert_eq!(order, [ids["tool"], ids["secret"], ids["blocked"], ids["clean"]]);
    let first = &body["data"][0];
    assert!(first.get("request").is_none() && first.get("response").is_none());
    assert_eq!(first["verdict"], "tool_blocked");
    assert_eq!(first["tool_decisions"], json!([{"name": "run_shell", "decision": "deny"}]));
}

#[test]
fn list_filters_by_verdict_rule_tool_and_model() {
    let g = guard();
    let ids = seed(&g);
    assert_eq!(got(&g, "verdict=blocked"), [ids["blocked"]]);
    assert_eq!(got(&g, "rule=ignore_previous"), [ids["blocked"]]);
    assert_eq!(got(&g, "rule=fs.rm_critical"), [ids["tool"]]);
    assert_eq!(got(&g, "rule=redact:openai_key"), [ids["secret"]]);
    assert_eq!(got(&g, "tool=run_shell"), [ids["tool"]]);
    assert_eq!(got(&g, "model=mock-secret"), [ids["secret"]]);
    assert!(!got(&g, "since=1h").is_empty());
    assert!(got(&g, "since=2999-01-01T00:00:00Z").is_empty());
    assert_eq!(got(&g, "limit=2").len(), 2);
    let page = g.get("/v1/ledger?limit=2").json();
    assert_eq!(page["next_before_id"], ids["secret"]);
    assert_eq!(got(&g, &format!("limit=2&before_id={}", page["next_before_id"])), [ids["blocked"], ids["clean"]]);
}

#[test]
fn bad_query_parameters_are_400_not_500() {
    let g = guard();
    assert_eq!(g.get("/v1/ledger?since=yesterday").status, 400);
    assert_eq!(g.get("/v1/ledger?limit=0").status, 422);
    assert_eq!(g.get("/v1/ledger?limit=501").status, 422);
    assert_eq!(g.get("/v1/ledger?limit=abc").status, 422);
    assert_eq!(g.get("/v1/approvals?status=bogus").status, 400);
    assert_eq!(g.get("/v1/ledger/not-a-number").status, 422);
    assert_eq!(g.get("/v1/ledger/424242").status, 404);
}

#[test]
fn event_detail_includes_hits_tool_calls_and_bodies() {
    let g = guard();
    let ids = seed(&g);
    let full = g.get(&format!("/v1/ledger/{}", ids["tool"])).json();
    assert_eq!(full["request"]["messages"][0]["content"], "wipe");
    assert!(full["response"]["choices"][0]["message"]["content"].as_str().unwrap().starts_with("⚠️"));
    let lean = g.get(&format!("/v1/ledger/{}?bodies=false", ids["tool"])).json();
    assert!(lean.get("request").is_none() && lean["tool_calls"][0].get("arguments").is_none());
}

#[test]
fn replay_lists_the_steps_in_order() {
    let g = guard();
    let ids = seed(&g);
    let replay = g.get(&format!("/v1/ledger/{}/replay", ids["tool"])).json();
    let phases: Vec<&str> = replay["steps"].as_array().unwrap().iter().map(|s| s["phase"].as_str().unwrap()).collect();
    assert_eq!(phases, ["received", "request_guard", "upstream", "response_guard", "tool_gate", "delivered"]);
    let nums: Vec<i64> = replay["steps"].as_array().unwrap().iter().map(|s| s["step"].as_i64().unwrap()).collect();
    assert_eq!(nums, [1, 2, 3, 4, 5, 6]);
    let gate = replay["steps"].as_array().unwrap().iter().find(|s| s["phase"] == "tool_gate").unwrap()["detail"]["calls"][0].clone();
    assert_eq!((gate["name"].as_str(), gate["decision"].as_str(), gate["rules"].clone()), (Some("run_shell"), Some("deny"), json!(["fs.rm_critical"])));
    assert_eq!(replay["steps"].as_array().unwrap().last().unwrap()["detail"], json!({"verdict": "tool_blocked", "http_status": 200}));
    assert!(replay.get("request").is_some() && replay.get("response").is_some() && replay.get("reevaluation").is_none());

    let blocked = g.get(&format!("/v1/ledger/{}/replay", ids["blocked"])).json();
    let phases: Vec<&str> = blocked["steps"].as_array().unwrap().iter().map(|s| s["phase"].as_str().unwrap()).collect();
    assert_eq!(phases, ["received", "request_guard", "delivered"], "a blocked request never reached the model");
    let guard_step = &blocked["steps"][1]["detail"];
    assert_eq!(guard_step["blocked"], true);
    assert!(guard_step["hits"].as_array().unwrap().iter().any(|h| h["kind"] == "ignore_previous"));

    let secret = g.get(&format!("/v1/ledger/{}/replay", ids["secret"])).json();
    let step = secret["steps"].as_array().unwrap().iter().find(|s| s["phase"] == "response_guard").unwrap();
    assert_eq!(step["detail"]["redactions"]["openai_key"], 1);
}

#[test]
fn reevaluating_an_unchanged_event_reports_no_change() {
    let g = guard();
    let ids = seed(&g);
    for (k, id) in &ids {
        let r = g.get(&format!("/v1/ledger/{id}/replay?reevaluate=true")).json()["reevaluation"].clone();
        assert_eq!(r["changed"], false, "{k}: {r}");
    }
    let tool = g.get(&format!("/v1/ledger/{}/replay?reevaluate=true", ids["tool"])).json()["reevaluation"].clone();
    assert_eq!(tool["tool_calls"], json!([{"name": "run_shell", "recorded": "deny", "now": "deny", "rules_now": ["fs.rm_critical"], "changed": false}]));
    let blocked = g.get(&format!("/v1/ledger/{}/replay?reevaluate=true", ids["blocked"])).json()["reevaluation"].clone();
    assert_eq!(blocked["request"]["now_blocked"], true);
}

#[test]
fn reevaluating_against_a_stricter_policy_shows_the_difference() {
    let dir = temp_dir("strict");
    let path = dir.join("shared.sqlite3").to_string_lossy().into_owned();
    let p1 = path.clone();
    let lenient = guard_with(move |s| {
        s.ledger_path = p1;
        s.on_untrusted_injection = "flag".into();
    });
    let r = lenient.chat(conversation_with_tool_result(INJECTED_PAGE), "mock-echo", json!({}));
    assert_eq!(r.status, 200);
    let id = r.event_id();
    let before = lenient.get(&format!("/v1/ledger/{id}/replay?reevaluate=true")).json()["reevaluation"].clone();
    assert_eq!(before["changed"], false);
    let strict = guard_with(move |s| {
        s.ledger_path = path;
        s.on_untrusted_injection = "block".into();
    });
    let after = strict.get(&format!("/v1/ledger/{id}/replay?reevaluate=true")).json()["reevaluation"].clone();
    assert_eq!((after["changed"].clone(), after["request"]["now_blocked"].clone(), after["request"]["changed"].clone()), (json!(true), json!(true), json!(true)));
}

#[test]
fn reevaluate_needs_stored_bodies() {
    let g = guard_with(|s| s.ledger_store_bodies = false);
    let id = g.say("hello").event_id();
    let r = g.get(&format!("/v1/ledger/{id}/replay?reevaluate=true")).json();
    assert!(r["reevaluation"]["changed"].is_null());
    assert!(r["reevaluation"]["error"].as_str().unwrap().contains("not stored"));
    assert!(r.get("request").is_some() && r["request"].is_null());
    assert_eq!(g.get(&format!("/v1/ledger/{id}")).json()["verdict"], "allowed", "decisions are kept even when bodies are not");
}

#[test]
fn chain_verification_over_http_and_tamper_detection() {
    let g = guard();
    let ids = seed(&g);
    assert_eq!(g.get("/v1/ledger/verify").json(), json!({"ok": true, "checked": 4, "first_bad_id": null, "reason": null}));
    let con = rusqlite::Connection::open(&g.state.ledger.path).unwrap();
    con.execute("UPDATE events SET verdict='allowed' WHERE id=?1", [ids["blocked"]]).unwrap();
    drop(con);
    let bad = g.get("/v1/ledger/verify").json();
    assert_eq!((bad["ok"].clone(), bad["first_bad_id"].clone()), (json!(false), json!(ids["blocked"])));
}

#[test]
fn tool_preview_endpoint_is_a_dry_run() {
    let g = guard();
    let r = g.post("/v1/tools/preview", &json!({"name": "run_shell", "arguments": {"command": "rm -rf ~"}}));
    assert_eq!(r.status, 200);
    let p = r.json();
    assert_eq!((p["dry_run"].clone(), p["executed"].clone(), p["decision"].clone()), (json!(true), json!(false), json!("deny")));
    assert_eq!(g.get("/v1/approvals").json()["data"], json!([]));
    assert_eq!(g.get("/v1/ledger").json()["data"], json!([]), "a preview is not a ledger event");
    assert_eq!(g.post("/v1/tools/preview", &json!({"name": "get_weather", "arguments": {"city": "Taipei"}})).json()["decision"], "allow");
    assert_eq!(g.post("/v1/tools/preview", &json!({"arguments": {}})).status, 400);
    assert_eq!(g.post_raw("/v1/tools/preview", b"nope").status, 400);
    assert!(g.mock.all_requests().is_empty());
}

#[test]
fn the_ledger_file_is_a_wal_sqlite_database_with_the_documented_schema() {
    let g = guard();
    g.say("hello");
    let con = rusqlite::Connection::open(&g.state.ledger.path).unwrap();
    let mode: String = con.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "wal");
    let version: i64 = con.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    assert_eq!(version, 1);
    let tables: Vec<String> = con.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").unwrap().query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    for t in ["approvals", "events", "rule_hits", "tool_calls"] {
        assert!(tables.iter().any(|n| n == t), "{t} in {tables:?}");
    }
}

#[test]
fn a_ledger_written_by_the_python_service_verifies_here() {
    // `python_ledger.sql` is a dump of a ledger produced by the Python implementation
    // (regenerate it with tests/fixtures/make_python_ledger.py).
    let dump = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/python_ledger.sql")).expect("fixture present");
    let dir = temp_dir("pyledger");
    let copy = dir.join("python_ledger.sqlite3");
    {
        let con = rusqlite::Connection::open(&copy).unwrap();
        con.execute_batch(&dump).unwrap();
    }
    let ledger = noncegate::ledger::Ledger::open(copy.to_str().unwrap(), true).unwrap();
    let v: Value = ledger.verify_chain().unwrap();
    assert_eq!(v, json!({"ok": true, "checked": 3, "first_bad_id": null, "reason": null}));
    // The Rust service can keep appending to it, and the chain stays valid.
    let mut ev = noncegate::ledger::EventRecord::new("chat", "allowed");
    ev.model = Some("m".into());
    ev.http_status = Some(200);
    ledger.record_event(&ev).unwrap();
    let v = ledger.verify_chain().unwrap();
    assert_eq!((v["ok"].clone(), v["checked"].clone()), (json!(true), json!(4)));
    // And the events the Python side wrote read back with their hits and tool calls.
    let detail = ledger.get_event(3, true, true).unwrap().unwrap();
    assert_eq!(detail["tool_calls"][0]["name"], "run_shell");
    assert_eq!(detail["hits"][0]["kind"], "fs.rm_critical");
}
