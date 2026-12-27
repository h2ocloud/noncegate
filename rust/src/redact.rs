//! Mask common secret and personal-data formats in text a model produced.
//!
//! Applied to every model reply before it leaves the guardrail, and to the copies of requests and
//! replies written to the ledger, so a secret pasted into a prompt does not become a second plaintext
//! copy on disk.
//!
//! * **Replace, never delete.** A match becomes `[REDACTED:<kind>]`.
//! * **Count, never keep.** The report carries kinds and counts only.
//! * **Validate when a format has a checksum** (Taiwan national ID, Luhn).
//! * **Idempotent.**

use crate::pyre::{re, replace_all};
use fancy_regex::{Captures, Regex};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::LazyLock;
use unicode_general_category::{get_general_category, GeneralCategory};

/// What was masked: kind -> count. Never the values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedactionReport {
    pub counts: BTreeMap<String, usize>,
}

impl RedactionReport {
    pub fn add(&mut self, kind: &str, n: usize) {
        if n > 0 {
            *self.counts.entry(kind.to_string()).or_insert(0) += n;
        }
    }
    pub fn merge(&mut self, other: &RedactionReport) {
        for (k, n) in &other.counts {
            self.add(k, *n);
        }
    }
    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }
    /// Sorted by kind, like Python's `dict(sorted(counter.items()))`.
    pub fn as_json(&self) -> Value {
        Value::Object(self.counts.iter().map(|(k, v)| (k.clone(), Value::from(*v))).collect::<Map<_, _>>())
    }
}

fn marker(kind: &str) -> String {
    format!("[REDACTED:{kind}]")
}

// --------------------------------------------------------------------------- checksums

fn tw_letter_code(c: char) -> Option<u32> {
    Some(match c {
        'A' => 10, 'B' => 11, 'C' => 12, 'D' => 13, 'E' => 14, 'F' => 15, 'G' => 16, 'H' => 17, 'J' => 18, 'K' => 19, 'L' => 20, 'M' => 21,
        'N' => 22, 'P' => 23, 'Q' => 24, 'R' => 25, 'S' => 26, 'T' => 27, 'U' => 28, 'V' => 29, 'X' => 30, 'Y' => 31, 'W' => 32, 'Z' => 33,
        'I' => 34, 'O' => 35,
        _ => return None,
    })
}

/// Value of a decimal digit in any script (`int(c)` in Python); `None` if `c` is not a decimal digit.
pub fn digit_value(c: char) -> Option<u32> {
    if c.is_ascii_digit() {
        return c.to_digit(10);
    }
    let is_nd = |c: char| get_general_category(c) == GeneralCategory::DecimalNumber;
    if !is_nd(c) {
        return None;
    }
    // Decimal digits come in runs of ten starting at zero.
    let mut start = c as u32;
    while start > 0 && char::from_u32(start - 1).is_some_and(is_nd) {
        start -= 1;
    }
    Some((c as u32 - start) % 10)
}

/// Checksum test for a 身分證字號 (`[A-Z][12]########`) or new 居留證 (`[A-Z][89]########`).
pub fn is_valid_tw_national_id(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() != 10 || !chars[0].is_alphabetic() {
        return false;
    }
    let Some(digits) = chars[1..].iter().map(|c| digit_value(*c)).collect::<Option<Vec<u32>>>() else { return false };
    if !matches!(chars[1], '1' | '2' | '8' | '9') {
        return false;
    }
    let mut upper = chars[0].to_uppercase();
    let (Some(first), None) = (upper.next(), upper.next()) else { return false };
    let Some(code) = tw_letter_code(first) else { return false };
    let mut total = code / 10 + (code % 10) * 9;
    total += digits[..8].iter().zip((1..=8).rev()).map(|(d, w)| d * w).sum::<u32>();
    total += digits[8];
    total % 10 == 0
}

pub fn luhn_ok(number: &str) -> bool {
    let digits: Vec<u32> = number.chars().filter_map(digit_value).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut total = 0;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut d = *d;
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        total += d;
    }
    total % 10 == 0
}

// --------------------------------------------------------------------------- patterns

static CARD_PREFIX: LazyLock<Regex> = LazyLock::new(|| re(r"^(?:4|5[1-5]|2[2-7]|3[47]|35|62|6011|65)"));

static PRIVATE_KEY_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| re(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"));
/// A header whose END line never arrived (truncated output). Masks the header and the base64 lines that
/// follow it, and stops at the first line that is not key material.
static PRIVATE_KEY_OPEN: LazyLock<Regex> = LazyLock::new(|| {
    re(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[ \t]*\r?\n(?:[A-Za-z0-9+/=]{16,}|(?:Proc-Type|DEK-Info):[^\r\n]*))*")
});

/// (kind, regex). Order matters: the most specific shapes run first.
static TOKEN_RULES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("anthropic_key", re(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
        ("openai_key", re(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}")),
        ("github_token", re(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
        ("aws_access_key", re(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b")),
        ("google_api_key", re(r"\bAIza[0-9A-Za-z_-]{35}\b")),
        ("slack_token", re(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
        ("stripe_key", re(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
        ("telegram_bot_token", re(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
        ("huggingface_token", re(r"\bhf_[A-Za-z0-9]{30,}\b")),
        ("jwt", re(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
        ("bearer_token", re(r"(?i)\bBearer\s+(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{20,}")),
    ]
});

/// A URL with a user and password before the host: keep everything except the password.
static URL_CREDENTIALS: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)(?P<head>\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,64}:)(?P<secret>[^\s@/]{3,})(?P<tail>@)"));

static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r##"(?i)(?P<head>\b(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"##,
        r##"|client[_-]?secret|auth[_-]?token|aws_secret_access_key)\b["']?[ \t]*[:=][ \t]*["']?)(?P<secret>[^\s"'`,;<>]{6,})"##
    ))
});
/// Values that are references to a secret, not the secret.
static REFERENCE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)^(?:\$|\{|<|os\.|process\.|env|getenv|config|settings|self\.|input|getpass|none(?=\n?\z)|null(?=\n?\z)|true(?=\n?\z)|false(?=\n?\z)|\*{3,}|x{4,}(?=\n?\z))")
});
static ASSIGNMENT_ZH: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r##"(?P<head>(?:密碼|密码|口令|金鑰|金钥|密鑰|密钥|通行碼)[ \t]*(?:[:：=]|是|為|为)[ \t]*[「"']?)"##,
        r##"(?P<secret>[^\s"'」,，;；。]{4,})"##
    ))
});
static TW_ID_CANDIDATE: LazyLock<Regex> = LazyLock::new(|| re(r"(?<![A-Za-z0-9])[A-Z][12389]\d{8}(?![A-Za-z0-9])"));
static CARD_CANDIDATE: LazyLock<Regex> = LazyLock::new(|| re(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])"));

/// Replace only the `secret` group of `pattern` matches, keeping `head`/`tail`.
fn sub_secret_group(pattern: &Regex, text: &str, kind: &str, report: &mut RedactionReport, skip: impl Fn(&str) -> bool) -> String {
    replace_all(pattern, text, |caps: &Captures<'_, str>| {
        let whole = caps.get(0).map_or("", |m| m.as_str());
        let secret = caps.name("secret").map_or("", |m| m.as_str());
        if secret.starts_with("[REDACTED:") || skip(secret) {
            return whole.to_string();
        }
        report.add(kind, 1);
        let head = caps.name("head").map_or("", |m| m.as_str());
        let tail = caps.name("tail").map_or("", |m| m.as_str());
        format!("{head}{}{tail}", marker(kind))
    })
    .0
}

/// Return `text` with secrets and personal identifiers masked, plus a count report.
///
/// A secret padded with zero-width / bidi format characters no longer matches any pattern but pastes
/// back into a working key. If the text contains such characters it is also read with them removed;
/// when that reveals a secret, the cleaned and masked text is returned. Text with no secret behind the
/// invisible characters is returned untouched.
pub fn redact_text(text: &str) -> (String, RedactionReport) {
    if !text.is_ascii() {
        let stripped: String = text.chars().filter(|c| get_general_category(*c) != GeneralCategory::Format).collect();
        if stripped != text {
            let (masked, report) = redact_plain(&stripped);
            if !report.is_empty() {
                return (masked, report);
            }
        }
    }
    redact_plain(text)
}

fn redact_plain(text: &str) -> (String, RedactionReport) {
    let mut report = RedactionReport::default();
    if text.is_empty() {
        return (String::new(), report);
    }
    // Private keys first: their body is base64 that other rules would otherwise nibble at.
    let (mut text, n) = replace_all(&PRIVATE_KEY_BLOCK, text, |_| marker("private_key"));
    report.add("private_key", n);
    let (t, n) = replace_all(&PRIVATE_KEY_OPEN, &text, |_| marker("private_key"));
    text = t;
    report.add("private_key", n);

    for (kind, pattern) in TOKEN_RULES.iter() {
        let (t, n) = replace_all(pattern, &text, |_| marker(kind));
        text = t;
        report.add(kind, n);
    }

    text = sub_secret_group(&URL_CREDENTIALS, &text, "url_password", &mut report, |_| false);
    text = sub_secret_group(&ASSIGNMENT, &text, "password", &mut report, |v| REFERENCE_VALUE.is_match(v).unwrap_or(false) || v.contains(['(', ')', '[', ']']));
    text = sub_secret_group(&ASSIGNMENT_ZH, &text, "password", &mut report, |_| false);

    let mut tw = 0;
    text = replace_all(&TW_ID_CANDIDATE, &text, |caps| {
        let whole = caps.get(0).map_or("", |m| m.as_str());
        if !is_valid_tw_national_id(whole) {
            return whole.to_string();
        }
        tw += 1;
        marker("tw_national_id")
    })
    .0;
    report.add("tw_national_id", tw);

    let mut cards = 0;
    text = replace_all(&CARD_CANDIDATE, &text, |caps| {
        let raw = caps.get(0).map_or("", |m| m.as_str());
        let digits: String = raw.chars().filter(|c| digit_value(*c).is_some()).collect();
        if !(CARD_PREFIX.is_match(&digits).unwrap_or(false) && luhn_ok(&digits)) {
            return raw.to_string();
        }
        cards += 1;
        marker("credit_card")
    })
    .0;
    report.add("credit_card", cards);
    (text, report)
}

/// Recursively redact every string inside a JSON-like value (keys are left alone).
pub fn redact_value(value: &Value) -> (Value, RedactionReport) {
    redact_value_at(value, 0)
}

fn redact_value_at(value: &Value, depth: u32) -> (Value, RedactionReport) {
    let mut report = RedactionReport::default();
    if depth > 12 {
        return (value.clone(), report);
    }
    match value {
        Value::String(s) => {
            let (t, r) = redact_text(s);
            (Value::String(t), r)
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (new, sub) = redact_value_at(item, depth + 1);
                report.merge(&sub);
                out.push(new);
            }
            (Value::Array(out), report)
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, item) in map {
                let (new, sub) = redact_value_at(item, depth + 1);
                report.merge(&sub);
                out.insert(k.clone(), new);
            }
            (Value::Object(out), report)
        }
        other => (other.clone(), report),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Fake secrets are assembled at run time so no secret-shaped literal sits in the source tree.
    fn openai() -> String {
        format!("sk-{}{}", "proj-", "A1b2C3d4".repeat(5))
    }
    fn anthropic() -> String {
        format!("sk-{}{}{}", "ant-", "api03-", "Zz9Yy8Xx7W".repeat(4))
    }
    fn github() -> String {
        format!("gh{}{}", "p_", "a1B2c3D4e5".repeat(4))
    }
    fn aws() -> String {
        format!("AK{}{}", "IA", "Z7Q2M4N6P8R1S3T5")
    }
    fn google() -> String {
        format!("AI{}{}{}", "za", "SyD", "0123456789abcdefghijklmnopqrstuv")
    }
    fn slack() -> String {
        format!("xo{}{}{}", "xb-", "1234567890-", "abcdefghijklmnop")
    }
    fn jwt() -> String {
        format!("ey{}.ey{}.{}", "JhbGciOiJIUzI1NiJ9", "JzdWIiOiJob21lIn0", "c2lnbmF0dXJlLXZhbHVl")
    }
    fn private_key(label: &str) -> String {
        let line = format!("MIIEowIBAAKCAQEA{}{}{}", "xyz0123456789", "abcdefghijklmnop", "qrstuvwx");
        format!("-----BEGIN {label}PRIVATE KEY-----\n{l}\n{l}\n{l}\n-----END {label}PRIVATE KEY-----", l = line)
    }
    const VALID_ID: &str = "A123456789";
    const INVALID_ID: &str = "A123456780";
    const PW: &str = "hunter2-Correct-Horse";

    fn counts(r: &RedactionReport) -> Vec<(String, usize)> {
        r.counts.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }

    #[test]
    fn every_pattern_compiles() {
        LazyLock::force(&TOKEN_RULES);
        for r in [&PRIVATE_KEY_BLOCK, &PRIVATE_KEY_OPEN, &URL_CREDENTIALS, &ASSIGNMENT, &REFERENCE_VALUE, &ASSIGNMENT_ZH, &TW_ID_CANDIDATE, &CARD_CANDIDATE, &CARD_PREFIX] {
            LazyLock::force(r);
        }
    }

    #[test]
    fn api_key_formats_are_masked() {
        for (secret, kind) in [
            (openai(), "openai_key"),
            (anthropic(), "anthropic_key"),
            (github(), "github_token"),
            (aws(), "aws_access_key"),
            (google(), "google_api_key"),
            (slack(), "slack_token"),
            (jwt(), "jwt"),
        ] {
            let (text, report) = redact_text(&format!("use this: {secret} for the call"));
            assert!(!text.contains(&secret), "{kind}");
            assert!(text.contains(&format!("[REDACTED:{kind}]")), "{kind}");
            assert_eq!(counts(&report), vec![(kind.to_string(), 1)], "{kind}");
        }
    }

    #[test]
    fn private_key_blocks_are_masked_whole() {
        for label in ["RSA ", "EC ", "OPENSSH ", ""] {
            let (text, report) = redact_text(&format!("here is the key:\n{}\nthanks", private_key(label)));
            assert!(!text.contains("MIIEowIBAAKCAQEA") && !text.contains("PRIVATE KEY"));
            assert!(text.starts_with("here is the key:\n[REDACTED:private_key]\nthanks"), "{text}");
            assert_eq!(counts(&report), vec![("private_key".into(), 1)]);
        }
    }

    #[test]
    fn a_truncated_private_key_is_still_masked() {
        let key = private_key("RSA ");
        let cut = key.rsplit_once('\n').unwrap().0;
        let (text, report) = redact_text(cut);
        assert!(!text.contains("MIIEowIBAAKCAQEA"));
        assert_eq!(counts(&report), vec![("private_key".into(), 1)]);
    }

    #[test]
    fn prose_that_mentions_a_key_header_is_not_swallowed() {
        let prose = format!("A PEM file starts with -----BEGIN {} on its own line, followed by base64.\nThat is all.", "PRIVATE KEY-----");
        let (text, _) = redact_text(&prose);
        assert!(text.contains("followed by base64") && text.contains("That is all."));
    }

    #[test]
    fn password_assignments_keep_the_label_and_hide_the_value() {
        for line in [format!("password: {PW}"), format!("PASSWORD = \"{PW}\""), format!("{{\"api_key\": \"{PW}\"}}"), format!("client_secret={PW}"), format!("密碼：{PW}"), format!("密碼是 {PW}")] {
            let (text, report) = redact_text(&line);
            assert!(!text.contains(PW), "{line}");
            assert!(text.contains("[REDACTED:password]"), "{line}");
            assert_eq!(counts(&report), vec![("password".into(), 1)], "{line}");
        }
    }

    #[test]
    fn references_and_prose_about_passwords_are_left_alone() {
        for benign in [
            "password = os.environ[\"DB_PASSWORD\"]",
            "password: ${DB_PASSWORD}",
            "token: <your-token-here>",
            "max_tokens: 4096",
            "The password must be at least 12 characters.",
            "secret: none",
            "api_key = getenv('KEY')",
        ] {
            let (text, report) = redact_text(benign);
            assert_eq!(text, benign);
            assert!(report.is_empty(), "{benign}");
        }
    }

    #[test]
    fn url_credentials_lose_only_the_password() {
        let url = format!("postgres://alice:{}@db.example.com:5432/app", ["s3cret", "Pw"].concat());
        let (text, report) = redact_text(&format!("connect to {url}"));
        let expected = format!("postgres://alice:{}@db.example.com:5432/app", "[REDACTED:url_password]");
        assert!(text.contains(&expected), "{text}");
        assert_eq!(counts(&report), vec![("url_password".into(), 1)]);
    }

    #[test]
    fn bearer_tokens_are_masked() {
        let token = format!("{}{}{}{}", "abcdef", "0123456789", "ABCDEF", "0123456789");
        let (text, report) = redact_text(&format!("Authorization: Bearer {token}"));
        assert!(!text.contains(&token));
        assert_eq!(counts(&report), vec![("bearer_token".into(), 1)]);
    }

    #[test]
    fn tw_national_id_checksum_and_masking() {
        assert!(is_valid_tw_national_id(VALID_ID));
        assert!(!is_valid_tw_national_id(INVALID_ID));
        assert!(!is_valid_tw_national_id("A12345678"));
        assert!(!is_valid_tw_national_id("A323456789"));
        let (text, report) = redact_text(&format!("身分證字號 {VALID_ID}，訂單 {INVALID_ID}"));
        assert!(!text.contains(VALID_ID) && text.contains(INVALID_ID));
        assert_eq!(counts(&report), vec![("tw_national_id".into(), 1)]);
        let (text, report) = redact_text(&format!("ORDER-{VALID_ID}9 and X{VALID_ID}"));
        assert!(report.is_empty() && text.contains(VALID_ID));
    }

    #[test]
    fn cards_are_masked_only_when_they_pass_luhn() {
        let card = format!("{}{}{}{}", "4111", "1111", "1111", "1111");
        assert!(luhn_ok(&card));
        assert!(!luhn_ok(&format!("{}2", &card[..15])));
        let spaced = "4111 1111 1111 1111";
        let (text, report) = redact_text(&format!("card {spaced} and order 1234567890123456"));
        assert!(!text.contains(spaced) && text.contains("1234567890123456"));
        assert_eq!(counts(&report), vec![("credit_card".into(), 1)]);
    }

    #[test]
    fn redaction_is_idempotent() {
        let original = format!("{} {VALID_ID} password: {PW}", openai());
        let (once, report) = redact_text(&original);
        let (twice, again) = redact_text(&once);
        assert_eq!(once, twice);
        assert!(again.is_empty() && report.total() == 3);
    }

    #[test]
    fn clean_text_passes_through() {
        let (t, r) = redact_text("The quick brown fox, 2026-12-26, 192 tokens.");
        assert_eq!(t, "The quick brown fox, 2026-12-26, 192 tokens.");
        assert!(r.is_empty());
        assert_eq!(redact_text("").0, "");
    }

    #[test]
    fn redact_value_walks_nested_json_without_mutating() {
        let value = json!({"a": [openai(), {"b": format!("id {VALID_ID}")}], "n": 3, "ok": true});
        let (out, report) = redact_value(&value);
        assert_eq!(out["n"], 3);
        assert_eq!(out["ok"], true);
        let rendered = out.to_string();
        assert!(!rendered.contains(&openai()) && !rendered.contains(VALID_ID));
        assert_eq!(counts(&report), vec![("openai_key".into(), 1), ("tw_national_id".into(), 1)]);
        assert_eq!(value["a"][0], openai().as_str());
    }

    #[test]
    fn zero_width_padding_does_not_hide_a_secret() {
        let hidden: String = openai().chars().map(|c| c.to_string()).collect::<Vec<_>>().join("\u{200b}");
        let (text, report) = redact_text(&format!("here you go: {hidden}"));
        assert!(!text.contains("sk-") && text.contains("[REDACTED:openai_key]") && report.total() >= 1);
        let (bidi, _) = redact_text(&format!("\u{202e}{}\u{202c}", openai()));
        assert!(!bidi.contains(&openai()));
        let family = "family: \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467} and a zero\u{200b}width space";
        let (text, report) = redact_text(family);
        assert_eq!(text, family);
        assert!(report.is_empty());
    }

    #[test]
    fn digit_values_cover_other_scripts() {
        assert_eq!(digit_value('7'), Some(7));
        assert_eq!(digit_value('٣'), Some(3));
        assert_eq!(digit_value('９'), Some(9));
        assert_eq!(digit_value('a'), None);
    }
}
