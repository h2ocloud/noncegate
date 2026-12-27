//! The read-only report page: `GET /ui` plus its two static assets, compiled into the binary.
//!
//! The three files are the very ones the Python build serves (`src/home_guardrail/ui/`), embedded with
//! `include_str!`, so there is nothing to install next to the executable and no CDN to reach. The page
//! carries no data, only issues `GET` requests to the existing token-protected `/v1/ledger*` and
//! `/v1/approvals` endpoints, and is served under a strict Content-Security-Policy.

pub const INDEX_HTML: &str = include_str!("../../src/home_guardrail/ui/index.html");
pub const APP_CSS: &str = include_str!("../../src/home_guardrail/ui/app.css");
pub const APP_JS: &str = include_str!("../../src/home_guardrail/ui/app.js");

pub const CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// URL path -> (body, content type)
pub const ROUTES: [(&str, &str, &str); 3] = [
    ("/ui", INDEX_HTML, "text/html; charset=utf-8"),
    ("/ui/app.css", APP_CSS, "text/css; charset=utf-8"),
    ("/ui/app.js", APP_JS, "text/javascript; charset=utf-8"),
];

pub const SECURITY_HEADERS: [(&str, &str); 5] = [
    ("content-security-policy", CONTENT_SECURITY_POLICY),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
];
