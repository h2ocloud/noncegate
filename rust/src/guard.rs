//! The guardrail pipeline: what happens to a request before it reaches the model, and to a reply
//! before it reaches the client.
//!
//! Request side ([`guard_request`]): validate the shape; decide which messages are *untrusted* (every
//! `role: tool` message and any message the client marked `"untrusted": true`); scan with the injection
//! detector (a high-severity hit in untrusted content is acted on per `GUARDRAIL_ON_UNTRUSTED_INJECTION`:
//! `block`, `degrade` or `flag`); fence every untrusted body in a per-request random nonce and add the
//! standing rule telling the model that fenced text is data; scan tool *definitions* too.
//!
//! Response side ([`guard_response`]): mask secrets and personal identifiers in the model's text, judge
//! each proposed tool call and remove the ones that are denied or that need a human approval that has
//! not been given.

use crate::config::Settings;
use crate::hardening::extra_signals;
use crate::jsonx::{canonical, py_isspace, py_truthy, spaced};
use crate::ledger::{HitRecord, Ledger, LedgerError, ToolCallRecord};
use crate::prompting::envelope::{make_nonce, system_rule, EvidenceEnvelope, PromptInjectionGuard};
use crate::redact::{redact_text, redact_value, RedactionReport};
use crate::toolgate::{describe, evaluate_tool_call, ToolDecision, ALLOW, APPROVAL, DENY};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const ROLES: [&str; 6] = ["system", "developer", "user", "assistant", "tool", "function"];
const TOOL_FIELDS: [&str; 4] = ["tools", "functions", "tool_choice", "function_call"];
const TEXT_FIELDS: [&str; 3] = ["content", "reasoning_content", "reasoning"];

/// The request is malformed; `code` goes into the OpenAI-style error body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestError {
    pub message: String,
    pub code: &'static str,
}

impl RequestError {
    pub fn new(message: impl Into<String>, code: &'static str) -> Self {
        RequestError { message: message.into(), code }
    }
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn sha(value: &Value) -> String {
    hex::encode(Sha256::digest(canonical(value).as_bytes()))
}

// =========================================================================== request side

#[derive(Debug, Clone)]
pub struct RequestOutcome {
    pub blocked: bool,
    pub forwarded: Option<Value>,
    pub hits: Vec<HitRecord>,
    pub block_kinds: Vec<String>,
    pub block_message: String,
    pub nonce_fp: Option<String>,
    pub fenced_parts: usize,
    pub degraded: bool,
    pub truncated_parts: usize,
    pub model: Option<String>,
    pub stream: bool,
    /// The request as received, with secrets masked. Safe to store.
    pub stored_request: Value,
    pub request_sha256: String,
    pub stream_include_usage: bool,
}

impl RequestOutcome {
    pub fn modified(&self) -> bool {
        self.fenced_parts > 0 || self.degraded
    }
}

/// `(part index or None, text)` for each text segment of a message's content.
fn text_parts(content: Option<&Value>) -> Vec<(Option<usize>, String)> {
    match content {
        Some(Value::String(s)) => vec![(None, s.clone())],
        Some(Value::Array(parts)) => parts
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                let o = p.as_object()?;
                (o.get("type").and_then(Value::as_str) == Some("text")).then_some(())?;
                Some((Some(i), o.get("text")?.as_str()?.to_string()))
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Every `description` string in a tool definition, with its path.
fn description_texts(node: &Value, path: &str, depth: u32, out: &mut Vec<(String, String)>) {
    if depth > 8 {
        return;
    }
    match node {
        Value::Object(m) => {
            for (k, v) in m {
                match v {
                    Value::String(s) if k == "description" => out.push((format!("{path}.description"), s.clone())),
                    _ => description_texts(v, &format!("{path}.{k}"), depth + 1, out),
                }
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                description_texts(v, &format!("{path}[{i}]"), depth + 1, out);
            }
        }
        _ => {}
    }
}

fn action_for(severity: &str, mode: &str) -> &'static str {
    if severity != "high" {
        return "recorded";
    }
    match mode {
        "block" => "blocked",
        "degrade" => "degraded",
        "flag" => "flagged",
        _ => "ignored",
    }
}

/// Scan, fence and (if needed) refuse one chat-completions request.
pub fn guard_request(body: &Value, settings: &Settings) -> Result<RequestOutcome, RequestError> {
    let Value::Object(body_map) = body else {
        return Err(RequestError::new("request body must be a JSON object", "invalid_request"));
    };
    let messages = match body_map.get("messages") {
        Some(Value::Array(m)) if !m.is_empty() => m,
        _ => return Err(RequestError::new("'messages' must be a non-empty array", "invalid_messages")),
    };
    let model = match body_map.get("model") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(RequestError::new("'model' must be a string", "invalid_model")),
    };
    for (i, msg) in messages.iter().enumerate() {
        let ok = msg.as_object().and_then(|m| m.get("role")).and_then(Value::as_str).is_some_and(|r| ROLES.contains(&r));
        if !ok {
            return Err(RequestError::new(format!("messages[{i}] must be an object with a role in ['assistant', 'developer', 'function', 'system', 'tool', 'user']"), "invalid_messages"));
        }
    }

    let (stored, _) = redact_value(body);
    let scanner = PromptInjectionGuard::new();
    let nonce = make_nonce();
    let mut outcome = RequestOutcome {
        blocked: false,
        forwarded: None,
        hits: Vec::new(),
        block_kinds: Vec::new(),
        block_message: String::new(),
        nonce_fp: Some(hex::encode(Sha256::digest(nonce.as_bytes()))[..12].to_string()),
        fenced_parts: 0,
        degraded: false,
        truncated_parts: 0,
        model,
        stream: body_map.get("stream").is_some_and(py_truthy),
        request_sha256: sha(&stored),
        stored_request: stored,
        stream_include_usage: body_map.get("stream_options").and_then(Value::as_object).is_some_and(|o| o.get("include_usage").is_some_and(py_truthy)),
    };
    let mut block_kinds: Vec<String> = Vec::new();
    let mut new_messages: Vec<Value> = Vec::with_capacity(messages.len() + 1);

    let mut judge = |outcome: &mut RequestOutcome, text: &str, source: &str, untrusted: bool| {
        let mode = if untrusted { &settings.on_untrusted_injection } else { &settings.on_user_injection };
        let mut signals: Vec<(String, String, String)> = scanner.scan_text(text).signals.into_iter().map(|s| (s.kind, s.severity, s.excerpt)).collect();
        if settings.extra_rules {
            let seen: Vec<String> = signals.iter().map(|(k, _, _)| k.clone()).collect();
            signals.extend(extra_signals(text, &scanner).into_iter().filter(|x| !seen.contains(&x.kind)).map(|x| (x.kind, x.severity, x.excerpt)));
        }
        for (kind, severity, excerpt) in signals {
            let action = action_for(&severity, mode);
            outcome.hits.push(HitRecord::new("request", &kind, &severity, source, action, &redact_text(&excerpt).0));
            if action == "blocked" {
                let label = format!("{kind} ({source})");
                if !block_kinds.contains(&label) {
                    block_kinds.push(label);
                }
            } else if action == "degraded" {
                outcome.degraded = true;
            }
        }
    };

    for (i, original) in messages.iter().enumerate() {
        let mut msg = original.as_object().cloned().unwrap_or_default();
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("").to_string();
        let flagged_untrusted = msg.shift_remove("untrusted") == Some(Value::Bool(true)); // a proxy extension; never forwarded
        let is_tool_role = role == "tool" || role == "function";
        let untrusted = is_tool_role || flagged_untrusted;
        let source = format!("messages[{i}]:{role}{}", if untrusted && !is_tool_role { ":untrusted" } else { "" });

        if role == "assistant" || ((role == "system" || role == "developer") && !untrusted) {
            new_messages.push(Value::Object(msg));
            continue;
        }

        let mut content = msg.get("content").cloned();
        let mut parts = text_parts(content.as_ref());
        if untrusted && content.as_ref().is_some_and(|c| !c.is_null()) && parts.is_empty() && !content.as_ref().is_some_and(Value::is_array) {
            // A tool that returned a JSON object instead of a string: fence its text form.
            let text = spaced(content.as_ref().unwrap_or(&Value::Null));
            parts = vec![(None, text.clone())];
            content = Some(Value::String(text));
        }
        for (_, text) in &parts {
            judge(&mut outcome, text, &source, untrusted);
            let len = text.chars().count();
            if untrusted && len > settings.max_untrusted_chars {
                outcome.truncated_parts += 1;
                outcome.hits.push(HitRecord::new("request", "untrusted_truncated", "low", &source, "recorded", &format!("{len} chars > {}", settings.max_untrusted_chars)));
            }
        }

        if untrusted && !parts.is_empty() {
            let fence = |text: &str| EvidenceEnvelope::wrap_text(text, &nonce, &role, settings.max_untrusted_chars).render();
            match &content {
                Some(Value::String(s)) => {
                    msg.insert("content".into(), Value::String(fence(s)));
                    outcome.fenced_parts += 1;
                }
                Some(Value::Array(items)) => {
                    let mut new_parts = items.clone();
                    for (idx, text) in &parts {
                        if let Some(idx) = idx {
                            if let Some(obj) = new_parts[*idx].as_object_mut() {
                                obj.insert("text".into(), Value::String(fence(text)));
                                outcome.fenced_parts += 1;
                            }
                        }
                    }
                    msg.insert("content".into(), Value::Array(new_parts));
                }
                _ => {}
            }
        }
        new_messages.push(Value::Object(msg));
    }

    // Tool definitions are text a third party wrote (an MCP server's descriptions) and the model obeys them.
    for (field, label) in [("tools", "tools"), ("functions", "functions")] {
        if let Some(Value::Array(items)) = body_map.get(field) {
            for (j, tool) in items.iter().enumerate() {
                let mut found = Vec::new();
                description_texts(tool, "$", 0, &mut found);
                for (path, text) in found {
                    judge(&mut outcome, &text, &format!("{label}[{j}]{}", &path[1..]), true);
                }
            }
        }
    }

    if !block_kinds.is_empty() {
        outcome.blocked = true;
        outcome.block_message = format!(
            "Request blocked by the Local LLM Guardrail: possible prompt injection in untrusted content [{}]. The model was not called.",
            block_kinds.iter().take(5).cloned().collect::<Vec<_>>().join("; ")
        );
        outcome.block_kinds = block_kinds;
        return Ok(outcome);
    }

    if outcome.fenced_parts > 0 {
        let rule = system_rule(&nonce, true);
        let first = new_messages[0].as_object();
        let first_role = first.and_then(|m| m.get("role")).and_then(Value::as_str);
        let first_text = first.and_then(|m| m.get("content")).and_then(Value::as_str);
        match (first_role, first_text) {
            (Some("system" | "developer"), Some(text)) => {
                let mut updated = new_messages[0].as_object().cloned().unwrap_or_default();
                updated.insert("content".into(), Value::String(format!("{rule}\n\n{text}")));
                new_messages[0] = Value::Object(updated);
            }
            _ => new_messages.insert(0, json!({"role": "system", "content": rule})),
        }
    }

    let mut forwarded: Map<String, Value> = body_map.iter().filter(|(k, _)| k.as_str() != "messages").map(|(k, v)| (k.clone(), v.clone())).collect();
    forwarded.insert("messages".into(), Value::Array(new_messages));
    forwarded.insert("stream".into(), Value::Bool(false)); // the guard needs the whole reply; see README "Streaming"
    forwarded.shift_remove("stream_options");
    if outcome.degraded {
        for name in TOOL_FIELDS {
            forwarded.shift_remove(name);
        }
    }
    outcome.forwarded = Some(Value::Object(forwarded));
    Ok(outcome)
}

// =========================================================================== response side

#[derive(Debug, Clone)]
pub struct ResponseOutcome {
    pub delivered: Value,
    pub redactions: RedactionReport,
    pub hits: Vec<HitRecord>,
    pub tool_calls: Vec<ToolCallRecord>,
    pub blocked_tools: usize,
    pub held_tools: usize,
    pub approvals_created: Vec<i64>,
}

impl ResponseOutcome {
    pub fn modified(&self) -> bool {
        !self.redactions.is_empty() || self.blocked_tools > 0 || self.held_tools > 0
    }
}

fn notice(decision: &ToolDecision, approval_id: Option<i64>) -> String {
    let rules = if decision.matches.is_empty() { "-".to_string() } else { decision.rule_ids().join(", ") };
    if decision.decision == DENY {
        return format!(
            "⚠️ [Guardrail] 已攔截工具呼叫 / blocked tool call `{}` (rules: {rules}). Dry-run: {}. 此類呼叫不可核准 / it cannot be approved.",
            decision.name,
            describe(decision)
        );
    }
    let id = approval_id.map(|i| i.to_string()).unwrap_or_else(|| "None".into());
    format!(
        "⏸ [Guardrail] 工具呼叫 `{}` 待人工核准 / held for approval #{id} (rules: {rules}). Dry-run: {}. 核准 / approve: POST /v1/approvals/{id}/decision {{\"decision\":\"approve\"}}，然後請模型重新發出完全相同的呼叫 / then ask the model to repeat the identical call.",
        decision.name,
        describe(decision)
    )
}

/// `(name, raw arguments, call id)` of a proposed tool call.
fn call_fields(call: &Value) -> (String, Option<Value>, String) {
    let obj = call.as_object();
    let func = obj.and_then(|o| o.get("function")).and_then(Value::as_object);
    let name = func
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
        .or_else(|| obj.and_then(|o| o.get("name")).and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    let call_id = obj.and_then(|o| o.get("id")).and_then(Value::as_str).unwrap_or("").to_string();
    let args = match func.and_then(|f| f.get("arguments")) {
        Some(a) => Some(a.clone()),
        None => obj.and_then(|o| o.get("arguments")).cloned(),
    };
    (name, args, call_id)
}

/// Redact secrets and gate tool calls in an upstream chat-completion reply.
///
/// `approvals = None` is the dry-run mode used for re-evaluation: nothing is consumed or created, and
/// an approval-tier call is simply reported as held.
pub fn guard_response(upstream: &Value, settings: &Settings, approvals: Option<&Ledger>) -> Result<ResponseOutcome, LedgerError> {
    let delivered = if upstream.is_object() { upstream.clone() } else { json!({ "raw": upstream }) };
    let mut outcome = ResponseOutcome {
        delivered,
        redactions: RedactionReport::default(),
        hits: Vec::new(),
        tool_calls: Vec::new(),
        blocked_tools: 0,
        held_tools: 0,
        approvals_created: Vec::new(),
    };
    let mut delivered = std::mem::take(&mut outcome.delivered);
    if let Some(Value::Array(choices)) = delivered.get_mut("choices") {
        for (ci, choice) in choices.iter_mut().enumerate() {
            guard_choice(ci, choice, settings, approvals, &mut outcome)?;
        }
    }
    outcome.delivered = delivered;
    Ok(outcome)
}

fn guard_choice(ci: usize, choice: &mut Value, settings: &Settings, approvals: Option<&Ledger>, outcome: &mut ResponseOutcome) -> Result<(), LedgerError> {
    let Some(choice_obj) = choice.as_object_mut() else { return Ok(()) };
    let finish_reason = choice_obj.get("finish_reason").and_then(Value::as_str).map(String::from);
    let Some(Value::Object(msg)) = choice_obj.get_mut("message") else { return Ok(()) };

    // ---- secrets and personal identifiers in text --------------------------------
    for name in TEXT_FIELDS {
        let source = format!("choices[{ci}].message.{name}");
        let report = match msg.get_mut(name) {
            Some(Value::String(s)) => {
                let (masked, report) = redact_text(s);
                *s = masked;
                report
            }
            Some(Value::Array(parts)) => {
                let mut report = RedactionReport::default();
                for part in parts {
                    if let Some(Value::String(t)) = part.as_object_mut().and_then(|o| o.get_mut("text")) {
                        let (masked, sub) = redact_text(t);
                        *t = masked;
                        report.merge(&sub);
                    }
                }
                report
            }
            _ => continue,
        };
        outcome.redactions.merge(&report);
        for (kind, n) in &report.counts {
            outcome.hits.push(HitRecord::new("response", &format!("redact:{kind}"), "medium", &source, "redacted", &format!("{n} match(es)")));
        }
    }

    // ---- tool calls --------------------------------------------------------------
    let mut notices: Vec<String> = Vec::new();
    let calls: Vec<Value> = match msg.get("tool_calls") {
        Some(Value::Array(c)) => c.clone(),
        _ => Vec::new(),
    };
    let mut kept = Vec::new();
    for (cj, call) in calls.iter().enumerate() {
        let (name, raw_args, call_id) = call_fields(call);
        let source = format!("choices[{ci}].message.tool_calls[{cj}]:{name}");
        if judge_call(&name, raw_args.as_ref(), &call_id, &source, settings, approvals, outcome, &mut notices)? {
            kept.push(call.clone());
        }
    }
    if !calls.is_empty() {
        if kept.is_empty() {
            msg.shift_remove("tool_calls");
        } else {
            msg.insert("tool_calls".into(), Value::Array(kept));
        }
    }

    if let Some(Value::Object(legacy)) = msg.get("function_call").cloned() {
        let name = legacy.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        let source = format!("choices[{ci}].message.function_call:{name}");
        if !judge_call(&name, legacy.get("arguments"), "", &source, settings, approvals, outcome, &mut notices)? {
            msg.shift_remove("function_call");
        }
    }

    if !notices.is_empty() {
        let text = notices.join("\n\n");
        let merged = match msg.get("content") {
            Some(Value::String(existing)) if !existing.trim_matches(py_isspace).is_empty() => format!("{existing}\n\n{text}"),
            _ => text,
        };
        msg.insert("content".into(), Value::String(merged));
        let has_calls = msg.get("tool_calls").is_some_and(py_truthy) || msg.get("function_call").is_some_and(py_truthy);
        if !has_calls && matches!(finish_reason.as_deref(), Some("tool_calls" | "function_call")) {
            choice_obj.insert("finish_reason".into(), Value::String("stop".into()));
        }
    }
    Ok(())
}

/// Gate one call. `Ok(true)` keeps it in the reply.
#[allow(clippy::too_many_arguments)]
fn judge_call(
    name: &str,
    raw_args: Option<&Value>,
    call_id: &str,
    source: &str,
    settings: &Settings,
    approvals: Option<&Ledger>,
    outcome: &mut ResponseOutcome,
    notices: &mut Vec<String>,
) -> Result<bool, LedgerError> {
    let decision = evaluate_tool_call(name, raw_args);
    let (shown_args, _) = redact_value(&decision.arguments);
    let mut record = ToolCallRecord {
        name: if name.is_empty() { "?".into() } else { name.into() },
        args_sha256: decision.args_sha256.clone(),
        decision: decision.decision.to_string(),
        rules: decision.matches.iter().map(|m| m.as_value()).collect(),
        arguments: Some(shown_args),
        call_id: call_id.to_string(),
        approval_id: None,
    };
    for m in &decision.matches {
        outcome.hits.push(HitRecord::new("tool", &m.id, if m.tier == "deny" { "high" } else { "medium" }, source, if decision.decision == DENY { "blocked" } else { "held" }, &m.reason));
    }

    if name.is_empty() {
        // A call with no usable name cannot be judged, so it does not pass.
        record.decision = DENY.to_string();
        outcome.tool_calls.push(record);
        outcome.blocked_tools += 1;
        outcome.hits.push(HitRecord::new("tool", "tool.unnamed", "high", source, "blocked", "tool call without a function name"));
        notices.push("⚠️ [Guardrail] 已攔截沒有名稱的工具呼叫 / blocked a tool call that has no function name.".into());
        return Ok(false);
    }
    if decision.decision == ALLOW {
        outcome.tool_calls.push(record);
        return Ok(true);
    }
    if decision.decision == DENY {
        outcome.tool_calls.push(record);
        outcome.blocked_tools += 1;
        notices.push(notice(&decision, None));
        return Ok(false);
    }

    debug_assert_eq!(decision.decision, APPROVAL);
    let Some(ledger) = approvals else {
        outcome.tool_calls.push(record);
        outcome.held_tools += 1;
        notices.push(notice(&decision, None));
        return Ok(false);
    };
    if let Some(consumed) = ledger.consume_approval(&decision.name, &decision.args_sha256)? {
        record.decision = "allow_approved".into();
        record.approval_id = Some(consumed);
        outcome.tool_calls.push(record);
        outcome.hits.push(HitRecord::new("tool", "approval.consumed", "low", source, "passed_approved", &format!("approval #{consumed}")));
        return Ok(true);
    }
    let approval_id = ledger.create_approval(None, &decision.name, &decision.args_sha256, &describe(&decision), &record.rules, settings.approval_ttl_s)?;
    record.approval_id = Some(approval_id);
    outcome.tool_calls.push(record);
    outcome.approvals_created.push(approval_id);
    outcome.held_tools += 1;
    notices.push(notice(&decision, Some(approval_id)));
    Ok(false)
}

// =========================================================================== replay

/// Run today's rules over a stored event and compare with what was decided then.
///
/// Needs the stored bodies. The stored request is the *redacted* copy, which is the right input:
/// secrets do not change an injection verdict, and nothing sensitive is kept on disk.
pub fn reevaluate(event: &Value, settings: &Settings) -> Value {
    let mut result = Map::new();
    let mut changed = false;
    let hits: Vec<&Value> = event.get("hits").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
    let mut recorded_req: Vec<(String, String)> = hits
        .iter()
        .filter(|h| h["phase"] == "request" && h["kind"] != "untrusted_truncated")
        .map(|h| (h["kind"].as_str().unwrap_or("").to_string(), h["action"].as_str().unwrap_or("").to_string()))
        .collect();
    recorded_req.sort();
    recorded_req.dedup();
    let pairs = |v: &[(String, String)]| Value::Array(v.iter().map(|(a, b)| json!([a, b])).collect());
    if let Some(request @ Value::Object(_)) = event.get("request") {
        let entry = match guard_request(request, settings) {
            Ok(now) => {
                let mut now_hits: Vec<(String, String)> = now.hits.iter().filter(|h| h.kind != "untrusted_truncated").map(|h| (h.kind.clone(), h.action.clone())).collect();
                now_hits.sort();
                now_hits.dedup();
                json!({"recorded": pairs(&recorded_req), "now": pairs(&now_hits), "now_blocked": now.blocked, "changed": now_hits != recorded_req})
            }
            Err(e) => json!({"error": e.message, "changed": true}),
        };
        changed |= entry["changed"] == true;
        result.insert("request".into(), entry);
    }
    let mut tools = Vec::new();
    for t in event.get("tool_calls").and_then(Value::as_array).into_iter().flatten() {
        let name = t.get("name").and_then(Value::as_str).unwrap_or("");
        let recorded = t.get("decision").and_then(Value::as_str).unwrap_or("");
        let arguments = t.get("arguments").filter(|a| !a.is_null());
        if arguments.is_none() && !name.is_empty() {
            tools.push(json!({"name": name, "recorded": recorded, "now": null, "changed": false, "note": "arguments not stored"}));
            continue;
        }
        let now = evaluate_tool_call(name, arguments);
        let baseline = if recorded == "allow_approved" { "approval_required" } else { recorded };
        let differs = now.decision != baseline;
        tools.push(json!({"name": name, "recorded": recorded, "now": now.decision, "rules_now": now.rule_ids(), "changed": differs}));
        changed |= differs;
    }
    let mut out = Map::new();
    out.insert("changed".into(), Value::Bool(changed));
    for (k, v) in result {
        out.insert(k, v);
    }
    out.insert("tool_calls".into(), Value::Array(tools));
    Value::Object(out)
}
