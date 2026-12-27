//! Python-compatible JSON text.
//!
//! The ledger hash chain and the approval digests are SHA-256 over JSON text that the Python
//! implementation produced with `json.dumps(..., sort_keys=True, separators=(",", ":"),
//! ensure_ascii=False)`. To keep a ledger written by either implementation verifiable by the other,
//! the text has to match byte for byte, including how floats are spelled (`1e-05`, `1e+16`).

use serde_json::Value;
use std::fmt::Write;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    /// `sort_keys=True, separators=(",", ":")`
    Canonical,
    /// insertion order, `separators=(",", ":")`
    Compact,
    /// insertion order, Python's default `", "` / `": "`
    Spaced,
}

/// `repr(float)` as Python prints it.
pub fn py_float_repr(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let sci = format!("{:e}", f.abs());
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let n = digits.len() as i32;
    let sign = if f < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exp) {
        if exp >= 0 {
            if n <= exp + 1 {
                format!("{sign}{digits}{}.0", "0".repeat((exp + 1 - n) as usize))
            } else {
                let (a, b) = digits.split_at((exp + 1) as usize);
                format!("{sign}{a}.{b}")
            }
        } else {
            format!("{sign}0.{}{digits}", "0".repeat((-exp - 1) as usize))
        }
    } else {
        let m = if n == 1 { digits } else { format!("{}.{}", &digits[..1], &digits[1..]) };
        format!("{sign}{m}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs())
    }
}

fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_value(out: &mut String, v: &Value, style: Style) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else if let Some(f) = n.as_f64() {
                out.push_str(&py_float_repr(f));
            }
        }
        Value::String(s) => write_str(out, s),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(if style == Style::Spaced { ", " } else { "," });
                }
                write_value(out, item, style);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = m.iter().collect();
            if style == Style::Canonical {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            for (i, (k, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(if style == Style::Spaced { ", " } else { "," });
                }
                write_str(out, k);
                out.push_str(if style == Style::Spaced { ": " } else { ":" });
                write_value(out, item, style);
            }
            out.push('}');
        }
    }
}

fn render(v: &Value, style: Style) -> String {
    let mut out = String::new();
    write_value(&mut out, v, style);
    out
}

/// `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
pub fn canonical(v: &Value) -> String {
    render(v, Style::Canonical)
}

/// `json.dumps(v, separators=(",", ":"), ensure_ascii=False)`: what Starlette's `JSONResponse` sends.
pub fn compact(v: &Value) -> String {
    render(v, Style::Compact)
}

/// `json.dumps(v, ensure_ascii=False)` with Python's default separators.
pub fn spaced(v: &Value) -> String {
    render(v, Style::Spaced)
}

/// Python's `str.isspace()`: Unicode whitespace plus the four ASCII separators U+001C..U+001F.
pub fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `" ".join(text.split())`
pub fn collapse_ws(text: &str) -> String {
    text.split(py_isspace).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ")
}

/// Python's `str.isprintable()` for one character.
pub fn py_isprintable(c: char) -> bool {
    use unicode_general_category::{get_general_category as cat, GeneralCategory as G};
    if c == ' ' {
        return true;
    }
    !matches!(
        cat(c),
        G::Control | G::Format | G::Surrogate | G::PrivateUse | G::Unassigned | G::LineSeparator | G::ParagraphSeparator | G::SpaceSeparator
    )
}

fn repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if py_isprintable(c) => out.push(c),
            c if (c as u32) < 0x100 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if (c as u32) < 0x10000 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08x}", c as u32);
            }
        }
    }
    out.push(quote);
    out
}

/// `repr()` of the Python object `json.loads` would have produced, which is what `str(value)` shows.
pub fn py_repr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                py_float_repr(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => repr_str(s),
        Value::Array(a) => format!("[{}]", a.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("{}: {}", repr_str(k), py_repr(v))).collect::<Vec<_>>().join(", ")),
    }
}

/// Python truthiness of a JSON value (`bool(x)`).
pub fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn floats_are_spelled_like_python() {
        for (f, want) in [
            (0.5, "0.5"),
            (1.0, "1.0"),
            (100.0, "100.0"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e-5, "1.5e-05"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (123456789.125, "123456789.125"),
            (-2.5e20, "-2.5e+20"),
            (0.1, "0.1"),
            (0.0, "0.0"),
        ] {
            assert_eq!(py_float_repr(f), want, "{f}");
        }
    }

    #[test]
    fn canonical_sorts_keys_and_keeps_unicode() {
        let v = json!({"b": [1, 2.5, "é\n\u{1}"], "a": {"z": null, "y": true}});
        assert_eq!(canonical(&v), "{\"a\":{\"y\":true,\"z\":null},\"b\":[1,2.5,\"é\\n\\u0001\"]}");
        assert_eq!(compact(&v), "{\"b\":[1,2.5,\"é\\n\\u0001\"],\"a\":{\"z\":null,\"y\":true}}");
        assert_eq!(spaced(&json!({"k": [1, 2]})), "{\"k\": [1, 2]}");
    }

    #[test]
    fn repr_matches_python() {
        assert_eq!(py_repr(&json!(["a", 1, null, true, {"k": "it's"}])), "['a', 1, None, True, {'k': \"it's\"}]");
        assert_eq!(py_repr(&json!("tab\there")), "'tab\\there'");
    }

    #[test]
    fn collapse_ws_matches_split_join() {
        assert_eq!(collapse_ws("  a \t b\n\nc\u{1c}d  "), "a b c d");
    }
}
