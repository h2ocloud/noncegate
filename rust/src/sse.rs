//! Replay a finished chat completion as an OpenAI-style `text/event-stream`.
//!
//! The guardrail asks the upstream for the *whole* reply: a secret can span many token chunks, and a
//! dangerous tool call must be judged complete. Once the reply is guarded, clients that asked for
//! `stream: true` get it back in the chunk format they expect.

use crate::jsonx::compact;
use serde_json::{json, Map, Value};

fn frame(obj: &Value) -> String {
    format!("data: {}\n\n", compact(obj))
}

/// Pieces of at most `size` characters (code points, like Python slicing).
fn pieces(text: &str, size: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars.chunks(size.max(1)).map(|c| c.iter().collect()).collect()
}

fn truthy_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.is_empty())
}

pub fn sse_events(delivered: &Value, include_usage: bool) -> String {
    sse_events_sized(delivered, include_usage, 64)
}

pub fn sse_events_sized(delivered: &Value, include_usage: bool, piece_chars: usize) -> String {
    let id = truthy_str(delivered.get("id")).unwrap_or("chatcmpl-guardrail").to_string();
    let created = match delivered.get("created") {
        Some(v) if crate::jsonx::py_truthy(v) => v.clone(),
        _ => json!(crate::timeutil::unix_secs()),
    };
    let model = delivered.get("model").filter(|v| crate::jsonx::py_truthy(v)).cloned().unwrap_or_else(|| json!(""));
    let base = |choices: Value| -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("id".into(), json!(id));
        m.insert("object".into(), json!("chat.completion.chunk"));
        m.insert("created".into(), created.clone());
        m.insert("model".into(), model.clone());
        m.insert("choices".into(), choices);
        m
    };
    let chunk = |index: &Value, delta: Value, finish: Value| frame(&Value::Object(base(json!([{"index": index, "delta": delta, "finish_reason": finish}]))));

    let mut out = String::new();
    let empty = Vec::new();
    let choices = delivered.get("choices").and_then(Value::as_array).unwrap_or(&empty);
    for (position, choice) in choices.iter().enumerate() {
        let index = choice.as_object().and_then(|o| o.get("index")).cloned().unwrap_or_else(|| json!(position));
        let msg = choice.get("message").filter(|m| m.is_object()).cloned().unwrap_or_else(|| json!({}));
        out.push_str(&chunk(&index, json!({"role": msg.get("role").cloned().unwrap_or_else(|| json!("assistant"))}), Value::Null));
        for field in ["reasoning_content", "content"] {
            if let Some(text) = truthy_str(msg.get(field)) {
                for piece in pieces(text, piece_chars) {
                    out.push_str(&chunk(&index, json!({ field: piece }), Value::Null));
                }
            }
        }
        for (k, call) in msg.get("tool_calls").and_then(Value::as_array).unwrap_or(&empty).iter().enumerate() {
            let func = call.get("function").filter(|f| crate::jsonx::py_truthy(f)).cloned().unwrap_or_else(|| json!({}));
            out.push_str(&chunk(
                &index,
                json!({"tool_calls": [{"index": k, "id": call.get("id").cloned().unwrap_or_else(|| json!("")), "type": call.get("type").cloned().unwrap_or_else(|| json!("function")),
                                       "function": {"name": func.get("name").cloned().unwrap_or_else(|| json!("")), "arguments": ""}}]}),
                Value::Null,
            ));
            let args = match func.get("arguments") {
                Some(Value::String(s)) => s.clone(),
                Some(v) if crate::jsonx::py_truthy(v) => compact_default(v),
                _ => "{}".to_string(),
            };
            for piece in pieces(&args, piece_chars) {
                out.push_str(&chunk(&index, json!({"tool_calls": [{"index": k, "function": {"arguments": piece}}]}), Value::Null));
            }
        }
        let finish = choice.as_object().and_then(|o| o.get("finish_reason")).filter(|f| crate::jsonx::py_truthy(f)).cloned().unwrap_or_else(|| json!("stop"));
        out.push_str(&chunk(&index, json!({}), finish));
    }
    if include_usage {
        if let Some(usage @ Value::Object(_)) = delivered.get("usage") {
            let mut m = base(json!([]));
            m.insert("usage".into(), usage.clone());
            out.push_str(&frame(&Value::Object(m)));
        }
    }
    out.push_str("data: [DONE]\n\n");
    out
}

/// `json.dumps(v, ensure_ascii=False)` (Python's default separators), for arguments that were not a string.
fn compact_default(v: &Value) -> String {
    crate::jsonx::spaced(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(s: &str) -> Vec<String> {
        s.split("\n\n").filter(|f| !f.is_empty()).map(|f| f.trim_start_matches("data: ").to_string()).collect()
    }

    #[test]
    fn text_reply_streams_in_pieces_and_ends_with_done() {
        let reply = json!({"id": "x1", "created": 5, "model": "m", "choices": [{"index": 0, "message": {"role": "assistant", "content": "a".repeat(130)}, "finish_reason": "stop"}], "usage": {"total_tokens": 3}});
        let out = frames(&sse_events(&reply, false));
        assert_eq!(out.len(), 1 + 3 + 1 + 1);
        assert!(out[0].contains("\"delta\":{\"role\":\"assistant\"}") && out[0].contains("\"object\":\"chat.completion.chunk\""));
        assert!(out[4].contains("\"delta\":{},\"finish_reason\":\"stop\"") || out[4].contains("\"finish_reason\":\"stop\""));
        assert_eq!(out.last().unwrap(), "[DONE]");
        assert!(!sse_events(&reply, false).contains("usage"));
        assert!(sse_events(&reply, true).contains("\"usage\":{\"total_tokens\":3}"));
    }

    #[test]
    fn tool_calls_are_announced_then_their_arguments_streamed() {
        let reply = json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "get_weather", "arguments": "{\"city\":\"Taipei\"}"}}]}, "finish_reason": "tool_calls"}]});
        let text = sse_events(&reply, false);
        assert!(text.contains("\"name\":\"get_weather\",\"arguments\":\"\""));
        assert!(text.contains("\"arguments\":\"{\\\"city\\\":\\\"Taipei\\\"}\""));
        assert!(text.contains("\"finish_reason\":\"tool_calls\""));
        assert!(text.contains("chatcmpl-guardrail"));
    }
}
