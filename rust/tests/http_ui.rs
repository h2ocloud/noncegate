//! `GET /ui`: the read-only report page is embedded, byte-identical to the Python package's files, GET-only,
//! self-contained and carries no data (ported from the served-page half of the Python `tests/test_web_ui.py`).

mod common;
use common::*;
use serde_json::json;

const ASSETS: [(&str, &str); 3] = [("/ui", "index.html"), ("/ui/app.css", "app.css"), ("/ui/app.js", "app.js")];

fn ui_file(name: &str) -> Vec<u8> {
    std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../src/home_guardrail/ui").join(name)).unwrap()
}

#[test]
fn ui_is_served_with_html_css_and_js_identical_to_the_python_files() {
    let g = guard();
    for (path, name) in ASSETS {
        let r = g.get_anon(path);
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.body, ui_file(name), "{path} must be byte-identical to the Python package's file");
    }
    assert!(g.get_anon("/ui").header("content-type").starts_with("text/html"));
    assert!(g.get_anon("/ui/app.css").header("content-type").starts_with("text/css"));
    assert!(g.get_anon("/ui/app.js").header("content-type").starts_with("text/javascript"));
    assert!(g.get_anon("/ui").text().contains("NonceGate"));
}

#[test]
fn ui_needs_no_token_because_it_carries_no_data_but_the_api_behind_it_still_does() {
    let g = guard();
    assert_eq!(g.get_anon("/ui").status, 200);
    for path in ["/v1/ledger", "/v1/ledger/verify", "/v1/approvals", "/v1/ledger/1/replay"] {
        assert_eq!(g.get_anon(path).status, 401, "{path}");
    }
}

#[test]
fn ui_serves_no_secret_not_even_the_configured_tokens() {
    let g = guard();
    let served: String = ASSETS.iter().map(|(p, _)| g.get_anon(p).text()).collect();
    for secret in [&g.api_token, &g.mcp_token, &g.upstream_key] {
        assert!(!served.contains(secret.as_str()));
    }
}

#[test]
fn ui_refuses_every_state_changing_method() {
    let g = guard();
    for (path, _) in ASSETS {
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let r = http(method, &format!("{}{path}", g.url), &[("authorization", &format!("Bearer {}", g.api_token))], Some(vec![]));
            assert_eq!(r.status, 405, "{method} {path}");
            assert_eq!(r.header("allow").to_uppercase(), "GET");
        }
    }
}

#[test]
fn ui_requests_do_not_touch_the_ledger_or_the_model() {
    let g = guard();
    let before = g.get("/v1/ledger").json()["data"].clone();
    for (path, _) in ASSETS {
        g.get_anon(path);
        g.post(path, &json!({}));
    }
    assert_eq!(g.get("/v1/ledger").json()["data"], before);
    assert!(g.mock.all_requests().is_empty());
}

#[test]
fn security_headers() {
    let g = guard();
    for (path, _) in ASSETS {
        let r = g.get_anon(path);
        let csp = r.header("content-security-policy");
        for d in ["default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"] {
            assert!(csp.contains(d), "{path}: {d}");
        }
        assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval") && !csp.contains("http") && !csp.contains('*'));
        assert_eq!(r.header("x-content-type-options"), "nosniff");
        assert_eq!(r.header("x-frame-options"), "DENY");
        assert_eq!(r.header("referrer-policy"), "no-referrer");
        assert_eq!(r.header("cache-control"), "no-store");
    }
}

#[test]
fn other_paths_are_still_404() {
    let g = guard();
    for path in ["/ui/other.js", "/ui/app.js.map", "/ui/index.html", "/index.html"] {
        assert_eq!(g.get_anon(path).status, 404, "{path}");
    }
}

#[test]
fn no_external_urls_anywhere_in_the_embedded_page() {
    for name in ["index.html", "app.css", "app.js"] {
        let text = String::from_utf8(ui_file(name)).unwrap();
        for scheme in ["http://", "https://", "//cdn", "@import"] {
            assert!(!text.contains(scheme), "{name} contains {scheme}");
        }
    }
}
