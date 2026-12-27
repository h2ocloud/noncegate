//! The HTTP application: an OpenAI-compatible guardrail proxy plus ledger, approval and MCP endpoints.
//!
//! ```text
//! GET  /health, /healthz            liveness/readiness, unauthenticated, says nothing sensitive
//! POST /v1/chat/completions         guarded proxy to the upstream model (`stream` supported, buffered)
//! GET  /v1/models                   proxied model list
//! GET  /v1/ledger                   search events;  /v1/ledger/{id};  /v1/ledger/{id}/replay;  /v1/ledger/verify
//! GET  /v1/approvals                pending/decided human approvals;  POST /v1/approvals/{id}/decision
//! POST /v1/tools/preview            dry-run a tool call
//! POST /mcp                         read-only MCP server (Streamable HTTP, own token)
//! GET  /ui                          read-only report page (static HTML/CSS/JS, carries no data)
//! ```
//!
//! Everything except `/health(z)` and the static `/ui` page requires `Authorization: Bearer <token>` and
//! refuses when no token is configured. Every call that reaches the model path is written to the ledger
//! **before** the reply is released; if the ledger cannot be written the reply is withheld (503).

use crate::auth::authenticate;
use crate::config::Settings;
use crate::guard::{guard_request, guard_response, RequestError};
use crate::jsonx::{compact, py_isprintable, py_repr};
use crate::ledger::{EventFilter, EventRecord, Ledger, LedgerError};
use crate::mcp::handle_mcp_payload;
use crate::redact::redact_text;
use crate::replay::build_replay;
use crate::sse::sse_events;
use crate::toolgate::{evaluate_tool_call, preview};
use crate::upstream::{Upstream, UpstreamError};
use crate::{error, info, ui, warn};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::Instant;

const MAX_JSON_DEPTH: usize = 64;

/// The detection engine (rule scans, redaction, replay) runs on this many dedicated threads, not on the general
/// blocking pool. The compiled rule set is shared, but every thread that scans keeps its own regex scratch memory
/// (several MB each), so letting every concurrent request bring its own thread multiplied the resident set under
/// load for no gain: a scan takes well under a millisecond. Waiting upstream calls use the blocking pool instead.
const GUARD_THREADS: usize = 2;

type Job = Box<dyn FnOnce() + Send + 'static>;

fn guard_pool() -> &'static std::sync::mpsc::Sender<Job> {
    static POOL: std::sync::OnceLock<std::sync::mpsc::Sender<Job>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        for n in 0..GUARD_THREADS {
            let rx = rx.clone();
            std::thread::Builder::new()
                .name(format!("guard-{n}"))
                .stack_size(4 << 20)
                .spawn(move || loop {
                    let job = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    match job {
                        Ok(job) => job(),
                        Err(_) => break,
                    }
                })
                .expect("spawn a guard thread");
        }
        tx
    })
}

/// Run CPU-bound detection work on the guard threads. `Err(())` only if a guard thread is gone.
async fn on_guard<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, ()> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let job: Job = Box::new(move || {
        let _ = tx.send(work());
    });
    guard_pool().send(job).map_err(|_| ())?;
    rx.await.map_err(|_| ())
}

#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
    pub ledger: Arc<Ledger>,
    pub upstream: Arc<Upstream>,
}

// --------------------------------------------------------------------------- responses

fn respond(status: u16, content_type: &str, body: String, extra: &[(&str, String)]) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        h.insert(header::CONTENT_TYPE, v);
    }
    for (k, v) in extra {
        if let (Ok(name), Ok(val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            h.insert(name, val);
        }
    }
    resp
}

pub fn json_response(status: u16, body: &Value, extra: &[(&str, String)]) -> Response {
    respond(status, "application/json", compact(body), extra)
}

/// OpenAI-style error envelope, so existing SDKs surface the message.
pub fn error_body(message: &str, type_: &str, code: &str) -> Value {
    json!({"error": {"message": message, "type": type_, "code": code, "param": null}})
}

pub fn error_response(status: u16, message: &str, type_: &str, code: &str, extra: &[(&str, String)]) -> Response {
    json_response(status, &error_body(message, type_, code), extra)
}

fn detail_response(status: u16, detail: Value, extra: &[(&str, String)]) -> Response {
    json_response(status, &json!({ "detail": detail }), extra)
}

fn validation_error(kind: &str, loc: [&str; 2], msg: &str, input: &str) -> Response {
    detail_response(422, json!([{"type": kind, "loc": loc, "msg": msg, "input": input}]), &[])
}

async fn not_found() -> Response {
    detail_response(404, json!("Not Found"), &[])
}

async fn method_not_allowed_get() -> Response {
    detail_response(405, json!("Method Not Allowed"), &[("allow", "GET".into())])
}

async fn method_not_allowed_post() -> Response {
    detail_response(405, json!("Method Not Allowed"), &[("allow", "POST".into())])
}

async fn method_not_allowed_mcp() -> Response {
    detail_response(405, json!("Method Not Allowed"), &[("allow", "DELETE, GET, POST".into())])
}

fn ledger_down() -> Response {
    error_response(503, "the decision ledger could not be written, so the reply was withheld", "guardrail_error", "ledger_unavailable", &[])
}

fn internal_error() -> Response {
    detail_response(500, json!("Internal Server Error"), &[])
}

// --------------------------------------------------------------------------- helpers

fn client_label(headers: &HeaderMap) -> String {
    let raw = headers
        .get("x-guardrail-client")
        .filter(|v| !v.is_empty())
        .or_else(|| headers.get(header::USER_AGENT))
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default();
    let printable: String = raw.chars().filter(|c| py_isprintable(*c)).take(64).collect();
    redact_text(&printable).0
}

/// Authenticate or return the refusal response.
fn require(state: &AppState, headers: &HeaderMap, which: &str) -> Option<Response> {
    let expected = if which == "api" { &state.settings.api_token } else { &state.settings.mcp_token };
    let presented = headers.get(header::AUTHORIZATION).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    match authenticate(presented.as_deref(), expected, &which.to_uppercase()) {
        Ok(()) => None,
        Err(f) => {
            let extra: Vec<(&str, String)> = if f.status == 401 { vec![("www-authenticate", "Bearer".into())] } else { Vec::new() };
            Some(error_response(f.status, &f.message, "authentication_error", f.code, &extra))
        }
    }
}

/// True if `value` nests deeper than `MAX_JSON_DEPTH`. Iterative, so hostile input cannot recurse.
fn too_deep(value: &Value) -> bool {
    let mut stack = vec![(value, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        match node {
            Value::Object(m) => {
                if depth > MAX_JSON_DEPTH {
                    return true;
                }
                stack.extend(m.values().map(|c| (c, depth + 1)));
            }
            Value::Array(a) => {
                if depth > MAX_JSON_DEPTH {
                    return true;
                }
                stack.extend(a.iter().map(|c| (c, depth + 1)));
            }
            _ => {}
        }
    }
    false
}

async fn read_json(body: Body, headers: &HeaderMap, limit: usize) -> Result<Value, RequestError> {
    let too_large = || RequestError::new(format!("request body exceeds {limit} bytes"), "body_too_large");
    if let Some(declared) = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()) {
        if declared.bytes().all(|b| b.is_ascii_digit()) && declared.parse::<u128>().is_ok_and(|n| n > limit as u128) {
            return Err(too_large());
        }
    }
    let bytes = axum::body::to_bytes(body, limit).await.map_err(|_| too_large())?;
    let value: Value = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).map_err(|_| RequestError::new("request body is not valid JSON", "invalid_json"))? };
    if too_deep(&value) {
        return Err(RequestError::new(format!("request body nests deeper than {MAX_JSON_DEPTH} levels"), "invalid_json"));
    }
    Ok(value)
}

fn verdict(hits_nonempty: bool, degraded: bool, modified: bool, tool_blocked: bool) -> &'static str {
    if tool_blocked {
        "tool_blocked"
    } else if degraded {
        "degraded"
    } else if modified {
        "modified"
    } else if hits_nonempty {
        "flagged"
    } else {
        "allowed"
    }
}

fn record(state: &AppState, event: &EventRecord) -> Option<i64> {
    match state.ledger.record_event(event) {
        Ok(id) => Some(id),
        Err(e) => {
            error!("ledger write failed; withholding the reply: {e}");
            None
        }
    }
}

fn event_header(id: Option<i64>) -> Vec<(&'static str, String)> {
    id.map(|i| vec![("x-guardrail-event", i.to_string())]).unwrap_or_default()
}

/// Python `str(value)` of a decoded JSON value.
fn py_str(v: Option<&Value>) -> String {
    match v {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => py_repr(other),
    }
}

// --------------------------------------------------------------------------- health

async fn healthz(State(st): State<AppState>) -> Response {
    let ledger_ok = st.ledger.ping().unwrap_or(false);
    let s = &st.settings;
    let problems = !ledger_ok || !s.api_auth_configured() || !s.upstream_configured();
    let status = if !problems {
        "ok"
    } else if ledger_ok {
        "misconfigured"
    } else {
        "degraded"
    };
    let flag = |ok: bool, yes: &'static str, no: &'static str| if ok { yes } else { no };
    let body = json!({
        "status": status,
        "version": crate::VERSION,
        "ledger": flag(ledger_ok, "ok", "error"),
        "api_auth": flag(s.api_auth_configured(), "configured", "missing"),
        "mcp_auth": flag(s.mcp_auth_configured(), "configured", "missing"),
        "upstream": flag(s.upstream_configured(), "configured", "missing"),
    });
    json_response(if problems { 503 } else { 200 }, &body, &[])
}

// --------------------------------------------------------------------------- proxy

async fn chat_completions(State(st): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    let started = Instant::now();
    let elapsed = || started.elapsed().as_millis() as i64;
    let mut event = EventRecord::new("chat", "allowed");
    event.client = Some(client_label(&headers));

    let outcome = match read_json(body, &headers, st.settings.max_body_bytes).await {
        Ok(value) => {
            let settings = st.settings.clone();
            match on_guard(move || guard_request(&value, &settings)).await {
                Ok(r) => r,
                Err(_) => return internal_error(),
            }
        }
        Err(e) => Err(e),
    };
    let out = match outcome {
        Ok(out) => out,
        Err(exc) => {
            let status = if exc.code == "body_too_large" { 413 } else { 400 };
            event.verdict = "rejected".into();
            event.http_status = Some(status);
            event.error = Some(format!("{}: {}", exc.code, exc.message));
            event.latency_ms = Some(elapsed());
            let id = record(&st, &event);
            return error_response(status as u16, &exc.message, "invalid_request_error", exc.code, &event_header(id));
        }
    };

    event.model = out.model.clone();
    event.stream = out.stream;
    event.nonce_fp = out.nonce_fp.clone();
    event.request = Some(out.stored_request.clone());
    event.request_sha256 = Some(out.request_sha256.clone());
    event.hits = out.hits.clone();
    event.meta.insert("fenced_parts".into(), json!(out.fenced_parts));
    event.meta.insert("degraded".into(), json!(out.degraded));
    event.meta.insert("truncated_parts".into(), json!(out.truncated_parts));

    if out.blocked {
        event.verdict = "blocked".into();
        event.http_status = Some(400);
        event.latency_ms = Some(elapsed());
        event.error = Some(out.block_message.clone());
        let Some(id) = record(&st, &event) else { return ledger_down() };
        return error_response(400, &out.block_message, "guardrail_blocked", "prompt_injection_blocked", &[("x-guardrail-event", id.to_string()), ("x-guardrail-verdict", "blocked".into())]);
    }

    let forwarded = out.forwarded.clone().unwrap_or(Value::Null);
    let upstream = st.upstream.clone();
    let reply = match tokio::task::spawn_blocking(move || upstream.chat(&forwarded)).await {
        Ok(r) => r,
        Err(_) => return internal_error(),
    };
    let reply = match reply {
        Ok(v) => v,
        Err(exc) => {
            event.verdict = "error".into();
            event.http_status = Some(exc.status as i64);
            event.upstream_status = exc.upstream_status.map(i64::from);
            event.latency_ms = Some(elapsed());
            event.error = Some(format!("{}: {}", exc.code, exc.message));
            let id = record(&st, &event);
            return error_response(exc.status, &exc.message, "upstream_error", exc.code, &event_header(id));
        }
    };

    let (settings, ledger) = (st.settings.clone(), st.ledger.clone());
    let result = match on_guard(move || guard_response(&reply, &settings, Some(&ledger))).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            error!("approval backend failed; withholding the reply: {e}");
            return ledger_down();
        }
        Err(_) => return internal_error(),
    };
    event.response = Some(result.delivered.clone());
    event.upstream_status = Some(200);
    event.http_status = Some(200);
    event.hits.extend(result.hits.iter().cloned());
    event.tool_calls = result.tool_calls.clone();
    event.meta.insert("redactions".into(), result.redactions.as_json());
    event.meta.insert("blocked_tools".into(), json!(result.blocked_tools));
    event.meta.insert("held_tools".into(), json!(result.held_tools));
    let meaningful = event.hits.iter().any(|h| h.kind != "untrusted_truncated");
    event.verdict = verdict(meaningful, out.degraded, out.modified() || result.modified(), result.blocked_tools > 0 || result.held_tools > 0).into();
    event.latency_ms = Some(elapsed());
    let Some(id) = record(&st, &event) else { return ledger_down() };
    for approval_id in &result.approvals_created {
        if let Err(e) = st.ledger.attach_approval_event(*approval_id, id) {
            warn!("could not link approval {approval_id} to event {id}: {e}");
        }
    }
    let extra = [("x-guardrail-event", id.to_string()), ("x-guardrail-verdict", event.verdict.clone())];
    info!("chat event={id} model={} verdict={} ms={}", out.model.as_deref().unwrap_or("None"), event.verdict, event.latency_ms.unwrap_or(0));
    if out.stream {
        let mut headers: Vec<(&str, String)> = extra.to_vec();
        headers.push(("cache-control", "no-cache".into()));
        respond(200, "text/event-stream; charset=utf-8", sse_events(&result.delivered, out.stream_include_usage), &headers)
    } else {
        json_response(200, &result.delivered, &extra)
    }
}

async fn list_models(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    let started = Instant::now();
    let mut event = EventRecord::new("models", "allowed");
    event.client = Some(client_label(&headers));
    let upstream = st.upstream.clone();
    let data = match tokio::task::spawn_blocking(move || upstream.models()).await {
        Ok(r) => r,
        Err(_) => return internal_error(),
    };
    match data {
        Err(UpstreamError { status, code, message, upstream_status }) => {
            event.verdict = "error".into();
            event.http_status = Some(status as i64);
            event.upstream_status = upstream_status.map(i64::from);
            event.error = Some(format!("{code}: {message}"));
            record(&st, &event);
            error_response(status, &message, "upstream_error", code, &[])
        }
        Ok(data) => {
            event.http_status = Some(200);
            event.upstream_status = Some(200);
            event.latency_ms = Some(started.elapsed().as_millis() as i64);
            let Some(id) = record(&st, &event) else { return ledger_down() };
            json_response(200, &data, &[("x-guardrail-event", id.to_string())])
        }
    }
}

// --------------------------------------------------------------------------- ledger

type Pairs = Query<Vec<(String, String)>>;

/// The last value given for `key` (Starlette semantics).
fn param<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn int_param(pairs: &[(String, String)], key: &str) -> Result<Option<i64>, Response> {
    match param(pairs, key) {
        None => Ok(None),
        Some(raw) => raw
            .trim()
            .parse::<i64>()
            .map(Some)
            .map_err(|_| validation_error("int_parsing", ["query", key], "Input should be a valid integer, unable to parse string as an integer", raw)),
    }
}

fn limit_param(pairs: &[(String, String)], default: i64) -> Result<i64, Response> {
    let Some(v) = int_param(pairs, "limit")? else { return Ok(default) };
    if v < 1 {
        return Err(validation_error("greater_than_equal", ["query", "limit"], "Input should be greater than or equal to 1", param(pairs, "limit").unwrap_or("")));
    }
    if v > 500 {
        return Err(validation_error("less_than_equal", ["query", "limit"], "Input should be less than or equal to 500", param(pairs, "limit").unwrap_or("")));
    }
    Ok(v)
}

fn bool_param(pairs: &[(String, String)], key: &str, default: bool) -> Result<bool, Response> {
    let Some(raw) = param(pairs, key) else { return Ok(default) };
    match raw.trim().to_lowercase().as_str() {
        "1" | "true" | "t" | "yes" | "y" | "on" => Ok(true),
        "0" | "false" | "f" | "no" | "n" | "off" => Ok(false),
        _ => Err(validation_error("bool_parsing", ["query", key], "Input should be a valid boolean, unable to interpret input", raw)),
    }
}

fn ledger_failure(e: LedgerError) -> Response {
    match e {
        LedgerError::Value(m) => error_response(400, &m, "invalid_request_error", "invalid_query", &[]),
        other => {
            error!("ledger query failed: {other}");
            internal_error()
        }
    }
}

async fn ledger_list(State(st): State<AppState>, headers: HeaderMap, Query(pairs): Pairs) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    let limit = match limit_param(&pairs, 50) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let before_id = match int_param(&pairs, "before_id") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let text = |k: &str| param(&pairs, k).map(String::from);
    let filter = EventFilter { limit, before_id, verdict: text("verdict"), rule: text("rule"), model: text("model"), kind: text("kind"), since: text("since"), tool: text("tool") };
    match st.ledger.list_events(&filter) {
        Ok(events) => {
            let next = if events.len() as i64 == limit { events.last().map(|e| e["id"].clone()).unwrap_or(Value::Null) } else { Value::Null };
            json_response(200, &json!({"object": "list", "data": events, "next_before_id": next}), &[])
        }
        Err(e) => ledger_failure(e),
    }
}

async fn ledger_verify(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    match st.ledger.verify_chain() {
        Ok(v) => json_response(200, &v, &[]),
        Err(e) => ledger_failure(e),
    }
}

fn path_id(raw: &str) -> Result<i64, Response> {
    raw.trim().parse::<i64>().map_err(|_| validation_error("int_parsing", ["path", "event_id"], "Input should be a valid integer, unable to parse string as an integer", raw))
}

fn not_found_event(id: i64) -> Response {
    error_response(404, &format!("event {id} not found"), "invalid_request_error", "not_found", &[])
}

async fn ledger_get(State(st): State<AppState>, headers: HeaderMap, Path(raw): Path<String>, Query(pairs): Pairs) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    let (id, bodies) = match (path_id(&raw), bool_param(&pairs, "bodies", true)) {
        (Ok(id), Ok(b)) => (id, b),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match st.ledger.get_event(id, bodies, true) {
        Ok(Some(event)) => json_response(200, &event, &[]),
        Ok(None) => not_found_event(id),
        Err(e) => ledger_failure(e),
    }
}

async fn ledger_replay(State(st): State<AppState>, headers: HeaderMap, Path(raw): Path<String>, Query(pairs): Pairs) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    let (id, reevaluate) = match (path_id(&raw), bool_param(&pairs, "reevaluate", false)) {
        (Ok(id), Ok(b)) => (id, b),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    match st.ledger.get_event(id, true, true) {
        Ok(Some(event)) => {
            let settings = st.settings.clone();
            match on_guard(move || build_replay(&event, &settings, reevaluate)).await {
                Ok(replay) => json_response(200, &replay, &[]),
                Err(_) => internal_error(),
            }
        }
        Ok(None) => not_found_event(id),
        Err(e) => ledger_failure(e),
    }
}

// --------------------------------------------------------------------------- approvals & dry-run

async fn approvals_list(State(st): State<AppState>, headers: HeaderMap, Query(pairs): Pairs) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    let limit = match limit_param(&pairs, 50) {
        Ok(l) => l,
        Err(r) => return r,
    };
    match st.ledger.list_approvals(param(&pairs, "status"), limit) {
        Ok(data) => json_response(200, &json!({"object": "list", "data": data}), &[]),
        Err(e) => ledger_failure(e),
    }
}

async fn approvals_decide(State(st): State<AppState>, headers: HeaderMap, Path(raw): Path<String>, body: Body) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    let approval_id = match raw.trim().parse::<i64>() {
        Ok(i) => i,
        Err(_) => return validation_error("int_parsing", ["path", "approval_id"], "Input should be a valid integer, unable to parse string as an integer", &raw),
    };
    let body = match read_json(body, &headers, 8192).await {
        Ok(v) => v,
        Err(e) => return error_response(400, &e.message, "invalid_request_error", e.code, &[]),
    };
    let Some(obj) = body.as_object() else {
        return error_response(400, "body must be a JSON object", "invalid_request_error", "invalid_request", &[]);
    };
    match st.ledger.decide_approval(approval_id, &py_str(obj.get("decision").or(Some(&json!("")))), "api", &py_str(obj.get("note").or(Some(&json!(""))))) {
        Ok(decided) => json_response(200, &decided, &[]),
        Err(LedgerError::Approval { code, message }) => {
            let status = match code {
                "not_found" => 404,
                "not_pending" => 409,
                _ => 400,
            };
            error_response(status, &message, "invalid_request_error", code, &[])
        }
        Err(e) => ledger_failure(e),
    }
}

async fn tools_preview(State(st): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    if let Some(refusal) = require(&st, &headers, "api") {
        return refusal;
    }
    let body = match read_json(body, &headers, 65536).await {
        Ok(v) => v,
        Err(e) => return error_response(400, &e.message, "invalid_request_error", e.code, &[]),
    };
    let name = body.as_object().and_then(|o| o.get("name")).and_then(Value::as_str).filter(|n| !n.is_empty());
    let Some(name) = name else {
        return error_response(400, "body must be an object with a string 'name' (and optional 'arguments')", "invalid_request_error", "invalid_request", &[]);
    };
    let decision = evaluate_tool_call(name, body.get("arguments"));
    json_response(200, &preview(&decision), &[])
}

// --------------------------------------------------------------------------- MCP

async fn mcp_unsupported(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(refusal) = require(&st, &headers, "mcp") {
        return refusal;
    }
    // Stateless, JSON-only server: no SSE stream to open and no session to delete.
    detail_response(405, json!("Method Not Allowed"), &[("allow", "POST".into())])
}

async fn mcp_endpoint(State(st): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin = String::from_utf8_lossy(origin.as_bytes()).trim_end_matches('/').to_string();
        if !st.settings.allowed_origins.contains(&origin) {
            return error_response(403, "cross-origin requests are not accepted", "authentication_error", "origin_not_allowed", &[]);
        }
    }
    if let Some(refusal) = require(&st, &headers, "mcp") {
        return refusal;
    }
    let payload = match read_json(body, &headers, st.settings.max_body_bytes).await {
        Ok(v) => v,
        Err(e) => return json_response(400, &json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": e.message}}), &[]),
    };
    let (settings, ledger) = (st.settings.clone(), st.ledger.clone());
    match on_guard(move || handle_mcp_payload(&payload, &ledger, &settings)).await {
        Ok(Some(reply)) => json_response(200, &reply, &[]),
        Ok(None) => respond(202, "application/json", String::new(), &[]),
        Err(_) => internal_error(),
    }
}

// --------------------------------------------------------------------------- router

fn ui_route(body: &'static str, content_type: &'static str) -> axum::routing::MethodRouter<AppState> {
    get(move || async move {
        let extra: Vec<(&str, String)> = ui::SECURITY_HEADERS.iter().map(|(k, v)| (*k, v.to_string())).collect();
        respond(200, content_type, body.to_string(), &extra)
    })
    .fallback(method_not_allowed_get)
}

pub fn router(state: AppState) -> Router {
    let mut r = Router::new()
        .route("/healthz", get(healthz).fallback(method_not_allowed_get))
        .route("/health", get(healthz).fallback(method_not_allowed_get))
        .route("/v1/chat/completions", post(chat_completions).fallback(method_not_allowed_post))
        .route("/v1/models", get(list_models).fallback(method_not_allowed_get))
        .route("/v1/ledger", get(ledger_list).fallback(method_not_allowed_get))
        .route("/v1/ledger/verify", get(ledger_verify).fallback(method_not_allowed_get))
        .route("/v1/ledger/{event_id}", get(ledger_get).fallback(method_not_allowed_get))
        .route("/v1/ledger/{event_id}/replay", get(ledger_replay).fallback(method_not_allowed_get))
        .route("/v1/approvals", get(approvals_list).fallback(method_not_allowed_get))
        .route("/v1/approvals/{approval_id}/decision", post(approvals_decide).fallback(method_not_allowed_post))
        .route("/v1/tools/preview", post(tools_preview).fallback(method_not_allowed_post))
        .route("/mcp", post(mcp_endpoint).get(mcp_unsupported).delete(mcp_unsupported).fallback(method_not_allowed_mcp));
    for (path, body, content_type) in ui::ROUTES {
        r = r.route(path, ui_route(body, content_type));
    }
    r.fallback(not_found).with_state(state)
}

/// Open the ledger and build the shared state (used by `serve` and by tests).
pub fn build_state(settings: Settings) -> Result<AppState, LedgerError> {
    let ledger = Ledger::open(&settings.ledger_path, settings.ledger_store_bodies)?;
    let pruned = ledger.prune(settings.ledger_retention_days).unwrap_or(0);
    info!(
        "home guardrail {} up: ledger={} upstream={} api_auth={} mcp_auth={} pruned={}",
        crate::VERSION,
        settings.ledger_path,
        if settings.upstream_configured() { "set" } else { "MISSING" },
        if settings.api_auth_configured() { "ok" } else { "NOT CONFIGURED (all requests refused)" },
        if settings.mcp_auth_configured() { "ok" } else { "off (MCP refuses)" },
        pruned
    );
    let upstream = Upstream::new(&settings);
    Ok(AppState { settings: Arc::new(settings), ledger: Arc::new(ledger), upstream: Arc::new(upstream) })
}

/// Apply retention daily, not only at start-up, so a service that never restarts does not grow forever.
fn spawn_janitor(state: &AppState) {
    let (ledger, days) = (state.ledger.clone(), state.settings.ledger_retention_days);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(86_400)).await;
            match ledger.prune(days) {
                Ok(n) => info!("retention: removed {n} old events"),
                Err(e) => error!("retention pass failed: {e}"),
            }
        }
    });
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}

/// Bind and serve until SIGINT/SIGTERM.
pub async fn serve(settings: Settings) -> Result<(), String> {
    let addr = (settings.host.clone(), settings.port);
    let state = build_state(settings).map_err(|e| format!("cannot open the ledger: {e}"))?;
    spawn_janitor(&state);
    let listener = tokio::net::TcpListener::bind(addr.clone()).await.map_err(|e| format!("cannot listen on {}:{}: {e}", addr.0, addr.1))?;
    axum::serve(listener, router(state)).with_graceful_shutdown(shutdown_signal()).await.map_err(|e| e.to_string())
}

/// Convenience for tests: an `Arc`ed object map as JSON.
pub fn object(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<Map<_, _>>())
}
