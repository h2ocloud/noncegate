//! Turn a stored ledger event into an ordered, human-readable replay.

use crate::config::Settings;
use crate::guard::reevaluate;
use serde_json::{json, Map, Value};

fn pick(src: &Value, keys: &[&str]) -> Value {
    let mut m = Map::new();
    for k in keys {
        if let Some(v) = src.get(*k) {
            m.insert((*k).to_string(), v.clone());
        }
    }
    Value::Object(m)
}

/// Steps the guardrail went through for `event`, optionally re-judged by today's rules.
pub fn build_replay(event: &Value, settings: &Settings, reevaluate_now: bool) -> Value {
    let meta = event.get("meta").cloned().unwrap_or_else(|| json!({}));
    let meta_get = |k: &str, default: Value| meta.get(k).cloned().unwrap_or(default);
    let hits: Vec<Value> = event.get("hits").and_then(Value::as_array).cloned().unwrap_or_default();
    let verdict = event.get("verdict").and_then(Value::as_str).unwrap_or("");
    let kind = event.get("kind").and_then(Value::as_str).unwrap_or("");
    let phase_hits = |phase: &str, keys: &[&str]| Value::Array(hits.iter().filter(|h| h["phase"] == phase).map(|h| pick(h, keys)).collect::<Vec<_>>());
    let get = |k: &str| event.get(k).cloned().unwrap_or(Value::Null);

    let mut steps: Vec<Value> = vec![json!({
        "phase": "received",
        "at": get("ts"),
        "detail": {"kind": get("kind"), "model": get("model"), "stream": get("stream"), "client": get("client"), "request_sha256": get("request_sha256")},
    })];
    if kind == "chat" {
        steps.push(json!({
            "phase": "request_guard",
            "detail": {
                "hits": phase_hits("request", &["kind", "severity", "source", "action", "excerpt"]),
                "fenced_parts": meta_get("fenced_parts", json!(0)),
                "truncated_parts": meta_get("truncated_parts", json!(0)),
                "degraded": meta_get("degraded", json!(false)),
                "blocked": verdict == "blocked",
                "nonce_fingerprint": get("nonce_fp"),
            },
        }));
        if verdict != "blocked" && verdict != "rejected" {
            steps.push(json!({"phase": "upstream", "detail": {"status": get("upstream_status"), "latency_ms": get("latency_ms"), "error": get("error")}}));
        }
        if !matches!(verdict, "blocked" | "rejected" | "error") {
            steps.push(json!({"phase": "response_guard", "detail": {"redactions": meta_get("redactions", json!({})), "hits": phase_hits("response", &["kind", "action", "excerpt"])}}));
            let calls: Vec<Value> = event
                .get("tool_calls")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|t| {
                    json!({
                        "name": t["name"],
                        "decision": t["decision"],
                        "rules": t["rules"].as_array().map(|r| r.iter().map(|x| x["id"].clone()).collect::<Vec<_>>()).unwrap_or_default(),
                        "approval_id": t.get("approval_id").cloned().unwrap_or(Value::Null),
                        "args_sha256": t["args_sha256"],
                    })
                })
                .collect();
            steps.push(json!({"phase": "tool_gate", "detail": {"calls": calls}}));
        }
    }
    steps.push(json!({"phase": "delivered", "detail": {"verdict": verdict, "http_status": get("http_status")}}));
    for (number, step) in steps.iter_mut().enumerate() {
        if let Some(o) = step.as_object_mut() {
            o.insert("step".into(), json!(number + 1));
        }
    }

    let mut replay = Map::new();
    replay.insert("event".into(), pick(event, &["id", "request_id", "ts", "kind", "model", "verdict", "http_status", "entry_hash"]));
    replay.insert("steps".into(), Value::Array(steps));
    if let Some(request) = event.get("request") {
        replay.insert("request".into(), request.clone());
        replay.insert("response".into(), event.get("response").cloned().unwrap_or(Value::Null));
    }
    if reevaluate_now {
        let stored = event.get("bodies_stored") == Some(&Value::Bool(true));
        replay.insert(
            "reevaluation".into(),
            if stored { reevaluate(event, settings) } else { json!({"changed": null, "error": "bodies were not stored for this event (GUARDRAIL_LEDGER_STORE_BODIES=false)"}) },
        );
    }
    Value::Object(replay)
}
