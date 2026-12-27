//! Bearer authentication is fail-closed on every endpoint but /health(z); /health(z) tells the truth
//! (ported from the Python `tests/test_auth_and_health.py`).

mod common;
use common::*;
use serde_json::{json, Value};

fn api_routes() -> Vec<(&'static str, &'static str, Option<Value>)> {
    vec![
        ("POST", "/v1/chat/completions", Some(json!({"model": "mock-echo", "messages": [{"role": "user", "content": "hi"}]}))),
        ("GET", "/v1/models", None),
        ("GET", "/v1/ledger", None),
        ("GET", "/v1/ledger/verify", None),
        ("GET", "/v1/ledger/1", None),
        ("GET", "/v1/ledger/1/replay", None),
        ("GET", "/v1/approvals", None),
        ("POST", "/v1/approvals/1/decision", Some(json!({"decision": "approve"}))),
        ("POST", "/v1/tools/preview", Some(json!({"name": "get_weather"}))),
    ]
}

fn call(g: &Guard, method: &str, path: &str, body: &Option<Value>, auth: Option<&str>) -> Resp {
    let mut headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
    if let Some(a) = auth {
        headers.push(("authorization", a));
    }
    http(method, &format!("{}{path}", g.url), &headers, Some(body.as_ref().map(|b| b.to_string().into_bytes()).unwrap_or_default()))
}

#[test]
fn no_token_is_refused() {
    let g = guard();
    for (m, p, b) in api_routes() {
        let r = call(&g, m, p, &b, None);
        assert_eq!(r.status, 401, "{m} {p}");
        assert_eq!(r.header("www-authenticate"), "Bearer");
        assert_eq!(r.json()["error"]["code"], "missing_token");
    }
    assert!(g.mock.all_requests().is_empty(), "a refused request must never reach the model");
}

#[test]
fn wrong_or_malformed_token_is_refused() {
    let g = guard();
    let t = g.api_token.clone();
    let headers = [format!("Bearer {}", "w".repeat(32)), format!("Bearer {t}x"), format!("bearer {}", &t[..t.len() - 1]), t.clone(), "Basic dXNlcjpwYXNz".into(), "Bearer".into(), "Bearer  ".into()];
    for h in &headers {
        for (m, p, b) in api_routes() {
            let r = call(&g, m, p, &b, Some(h));
            assert_eq!(r.status, 401, "{m} {p} [{h}]");
            assert_eq!(r.json()["error"]["type"], "authentication_error");
        }
    }
    assert!(g.mock.all_requests().is_empty());
}

#[test]
fn the_mcp_token_does_not_open_the_api() {
    let g = guard();
    let h = format!("Bearer {}", g.mcp_token);
    for (m, p, b) in api_routes() {
        assert_eq!(call(&g, m, p, &b, Some(&h)).status, 401, "{m} {p}");
    }
}

#[test]
fn no_usable_token_configured_refuses_everything() {
    for token in ["", "short", "change-me-change-me-change-me", "your-token-here-0123456789", "password-password-password"] {
        let g = guard_with(|s| s.api_token = token.to_string());
        for (m, p, b) in api_routes() {
            for h in [None, Some(format!("Bearer {token}")), Some("Bearer ".to_string())] {
                let r = call(&g, m, p, &b, h.as_deref());
                assert_eq!(r.status, 503, "{token:?} {m} {p} {h:?}");
                assert_eq!(r.json()["error"]["code"], "auth_not_configured");
            }
        }
        assert!(g.mock.all_requests().is_empty());
    }
}

#[test]
fn the_right_token_is_accepted_and_is_not_echoed() {
    let g = guard();
    let r = g.get("/v1/ledger");
    assert_eq!(r.status, 200);
    assert!(!r.text().contains(&g.api_token));
}

#[test]
fn mcp_refuses_without_its_own_token() {
    let g = guard();
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string().into_bytes();
    for h in [None, Some(format!("Bearer {}", "n".repeat(32))), Some(format!("Bearer {}", g.api_token))] {
        let mut headers = vec![("content-type", "application/json")];
        if let Some(h) = h.as_deref() {
            headers.push(("authorization", h));
        }
        assert_eq!(http("POST", &format!("{}/mcp", g.url), &headers, Some(call.clone())).status, 401);
    }
}

#[test]
fn mcp_with_no_mcp_token_configured_refuses_even_the_api_token() {
    let g = guard_with(|s| s.mcp_token = String::new());
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string().into_bytes();
    for h in [None, Some(format!("Bearer {}", g.api_token)), Some("Bearer ".to_string())] {
        let mut headers = vec![("content-type", "application/json")];
        if let Some(h) = h.as_deref() {
            headers.push(("authorization", h));
        }
        let r = http("POST", &format!("{}/mcp", g.url), &headers, Some(call.clone()));
        assert_eq!((r.status, r.json()["error"]["code"].as_str()), (503, Some("auth_not_configured")));
    }
}

#[test]
fn health_is_open_and_ok_when_configured_on_both_paths() {
    let g = guard();
    for path in ["/healthz", "/health"] {
        let r = g.get_anon(path);
        assert_eq!(r.status, 200, "{path}");
        let b = r.json();
        assert_eq!((b["status"].as_str(), b["ledger"].as_str(), b["api_auth"].as_str(), b["upstream"].as_str()), (Some("ok"), Some("ok"), Some("configured"), Some("configured")));
        let mut keys: Vec<&String> = b.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["api_auth", "ledger", "mcp_auth", "status", "upstream", "version"]);
        assert!(!r.text().contains(&g.api_token) && !r.text().contains(&g.mcp_token));
    }
}

#[test]
fn health_does_not_contact_the_upstream() {
    let g = guard();
    g.get_anon("/healthz");
    g.get_anon("/health");
    assert!(g.mock.all_requests().is_empty());
}

#[test]
fn health_reports_a_misconfigured_install() {
    let g = guard_with(|s| {
        s.api_token = String::new();
        s.upstream_base_url = String::new();
    });
    let r = g.get_anon("/healthz");
    let b = r.json();
    assert_eq!(r.status, 503);
    assert_eq!((b["status"].as_str(), b["api_auth"].as_str(), b["upstream"].as_str()), (Some("misconfigured"), Some("missing"), Some("missing")));
}

#[test]
fn no_unauthenticated_docs_or_schema() {
    let g = guard();
    for path in ["/docs", "/redoc", "/openapi.json"] {
        assert_eq!(g.get_anon(path).status, 404);
    }
}

#[test]
fn unknown_paths_and_wrong_methods_look_like_the_python_service() {
    let g = guard();
    let nf = g.get_anon("/nope");
    assert_eq!((nf.status, nf.json()), (404, json!({"detail": "Not Found"})));
    let r = http("POST", &format!("{}/healthz", g.url), &[], Some(vec![]));
    assert_eq!((r.status, r.header("allow")), (405, "GET"));
    let r = http("GET", &format!("{}/v1/chat/completions", g.url), &[("authorization", &format!("Bearer {}", g.api_token))], None);
    assert_eq!((r.status, r.header("allow")), (405, "POST"));
}

#[test]
fn loopback_is_the_default_bind() {
    let s = noncegate::config::Settings::default();
    assert_eq!(s.host, "127.0.0.1");
    assert!(s.is_loopback());
}
