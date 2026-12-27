//! The isolated Telegram anomaly watcher: `noncegate watch-telegram`.
//!
//! This is an *external*, optional helper that happens to ship in the same executable. It is the only code in the
//! crate that ever talks to Telegram. The proxy server never calls into this module, so the proxy keeps no outbound
//! connection other than the configured upstream model.
//!
//! What it does: it polls the local, read-only `GET /v1/ledger` endpoint, remembers the newest event it has handled
//! in a small state file, and sends one Telegram message per *anomalous* event:
//!
//! * `blocked`           the request was refused by the injection fence
//! * `tool_blocked`      a dangerous tool call was removed from the model's reply
//! * `approval_required` a tool call is waiting for human approval
//! * `secret_redaction`  a secret or personal identifier was masked in the reply
//!
//! Normal `allowed` traffic is never sent.
//!
//! What a message may contain (a whitelist, not a filter): the text is *assembled* from a fixed set of fields, never
//! produced by serialising an event: event id, anomaly type(s), timestamp, rule names, redaction kinds and counts,
//! tool-gate decision counts, approval numbers and one fixed sentence per type. Prompts, replies, tool names, tool
//! arguments, model names, client labels, rule excerpts and secret values are never read into the message. Every
//! identifier that does go in is checked against a strict character set first.
//!
//! This is a behavioural port of `scripts/telegram_watcher.py`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Condvar, LazyLock, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde_json::Value;

pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8180";
pub const DEFAULT_STATE_FILE: &str = "data/telegram-watcher.state.json";
pub const DEFAULT_ENV_FILE: &str = ".env.telegram-watcher";
pub const DEFAULT_INTERVAL_S: f64 = 15.0;
pub const DEFAULT_MAX_ALERTS: i64 = 10;
pub const TELEGRAM_API: &str = "https://api.telegram.org";
/// Test hook: redirect `sendMessage` to a *loopback* mock. Anything else is refused (see [`load_config`]).
pub const TELEGRAM_API_BASE_ENV: &str = "NONCEGATE_TELEGRAM_API_BASE";

const PAGE_LIMIT: usize = 500; // the largest page GET /v1/ledger serves
const FIRST_PAGE: usize = 50; // a normal poll finds a handful of new events; only a backlog is walked in big pages
const MAX_PAGES: usize = 40; // at most 20k events behind the cursor are looked at in one poll
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_TEXT: usize = 3500; // Telegram allows 4096 characters
const MAX_BACKOFF_S: f64 = 300.0;
const STATE_VERSION: i64 = 1;
const LEDGER_TIMEOUT: Duration = Duration::from_secs(10);
const TELEGRAM_TIMEOUT: Duration = Duration::from_secs(15);
const SEND_DELAY_S: f64 = 1.1;

// ---------------------------------------------------------------------------------------------- the whitelist

pub const TAG_BLOCKED: &str = "blocked";
pub const TAG_TOOL_BLOCKED: &str = "tool_blocked";
pub const TAG_APPROVAL: &str = "approval_required";
pub const TAG_REDACTION: &str = "secret_redaction";
pub const TAG_ORDER: [&str; 4] = [TAG_BLOCKED, TAG_TOOL_BLOCKED, TAG_APPROVAL, TAG_REDACTION];

/// One fixed, non-sensitive sentence per anomaly type. Nothing from the event is interpolated into these.
fn tag_note(tag: &str) -> &'static str {
    match tag {
        TAG_BLOCKED => "the request was refused before it reached the model",
        TAG_TOOL_BLOCKED => "a dangerous tool call was removed from the model's reply",
        TAG_APPROVAL => "a tool call is waiting for human approval",
        _ => "secrets or personal identifiers were masked in the reply",
    }
}

/// Tool-gate decisions that may be counted in a message (fixed vocabulary).
const COUNTED_DECISIONS: [&str; 2] = ["deny", "approval_required"];
/// Rule-hit kinds that are bookkeeping, not findings.
const NOISE_KINDS: [&str; 2] = ["untrusted_truncated", "approval.consumed"];
const REDACT_PREFIX: &str = "redact:";
const MAX_RULES: usize = 8;
const MAX_REDACTION_KINDS: usize = 8;
const MAX_APPROVALS: usize = 5;

static IDENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_.:\-]{1,64}\z").expect("static regex"));
static TIMESTAMP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})?\z").expect("static regex"));
static BOT_TOKEN_SHAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[0-9]{5,15}:[A-Za-z0-9_\-]{20,}\z").expect("static regex"));
static CHAT_ID_SHAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A(?:-?[0-9]{3,20}|@[A-Za-z][A-Za-z0-9_]{4,})\z").expect("static regex"));

/// `value` if it is a short, plain identifier (letters, digits and `_ . : -`); otherwise `None`.
fn ident(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| IDENT.is_match(s))
}

/// An integer within `[low, high]`. Booleans, floats, strings and out-of-range numbers are `None`.
fn int_in(value: &Value, low: i64, high: i64) -> Option<i64> {
    value.as_i64().filter(|n| (low..=high).contains(n))
}

/// Everything a notification may say about one event. Built only by [`build_alert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub event_id: i64,
    pub ts: String,
    pub tags: Vec<&'static str>,
    pub rules: Vec<String>,
    /// `(kind, count)`; a count of 0 means the count was not available.
    pub redactions: Vec<(String, i64)>,
    /// `(decision, count)` for the counted tool-gate decisions.
    pub tool_decisions: Vec<(&'static str, i64)>,
    pub approval_ids: Vec<i64>,
}

/// Anomaly types of one `GET /v1/ledger` event summary. Empty for normal traffic.
pub fn classify(summary: &Value) -> Vec<&'static str> {
    let verdict = summary.get("verdict").and_then(Value::as_str);
    let approval = summary
        .get("tool_decisions")
        .and_then(Value::as_array)
        .is_some_and(|tools| tools.iter().any(|t| t.is_object() && t.get("decision").and_then(Value::as_str) == Some(TAG_APPROVAL)));
    let redaction = summary
        .get("hit_kinds")
        .and_then(Value::as_array)
        .is_some_and(|kinds| kinds.iter().any(|k| k.as_str().is_some_and(|s| s.starts_with(REDACT_PREFIX))));
    TAG_ORDER
        .into_iter()
        .filter(|tag| match *tag {
            TAG_BLOCKED => verdict == Some("blocked"),
            TAG_TOOL_BLOCKED => verdict == Some("tool_blocked"),
            TAG_APPROVAL => approval,
            _ => redaction,
        })
        .collect()
}

fn array_of(value: Option<&Value>) -> &[Value] {
    value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

/// Pick the allowed fields out of a summary (and, optionally, the event detail fetched without bodies).
///
/// `None` if the event is not an anomaly or has no usable id. Anything not on the whitelist is simply never read.
pub fn build_alert(summary: &Value, detail: Option<&Value>) -> Option<Alert> {
    let tags = classify(summary);
    let event_id = summary.get("id").and_then(|v| int_in(v, 1, 1_000_000_000));
    if tags.is_empty() {
        return None;
    }
    let event_id = event_id?;
    let ts = match summary.get("ts").and_then(Value::as_str) {
        Some(raw) if TIMESTAMP.is_match(raw) => raw.to_string(),
        _ => "unknown".to_string(),
    };

    // Rule names: rule-hit kinds only (never their excerpts), plus tool-gate rule ids.
    let null = Value::Null;
    let detail = detail.filter(|d| d.is_object()).unwrap_or(&null);
    let calls: Vec<&Value> = array_of(detail.get("tool_calls")).iter().filter(|c| c.is_object()).collect();
    let mut kinds: Vec<&Value> = array_of(summary.get("hit_kinds")).iter().collect();
    for hit in array_of(detail.get("hits")).iter().filter(|h| h.is_object()) {
        kinds.extend(hit.get("kind"));
    }
    for call in &calls {
        for rule in array_of(call.get("rules")).iter().filter(|r| r.is_object()) {
            kinds.extend(rule.get("id"));
        }
    }
    let clean: BTreeSet<&str> = kinds.into_iter().filter_map(ident).filter(|k| !NOISE_KINDS.contains(k)).collect();
    let rules: Vec<String> = clean.iter().filter(|k| !k.starts_with(REDACT_PREFIX)).take(MAX_RULES).map(|k| (*k).to_string()).collect();

    // Redaction kinds and counts: the per-kind counts the ledger keeps in the event's meta, else the kinds alone.
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    let reported = detail.get("meta").and_then(|m| m.get("redactions")).and_then(Value::as_object);
    if let Some(reported) = reported {
        for (kind, n) in reported {
            let name = Some(kind.as_str()).filter(|k| IDENT.is_match(k));
            let count = int_in(n, 0, 1_000_000);
            if let (Some(name), Some(count)) = (name, count) {
                if count != 0 {
                    counts.insert(name.to_string(), count);
                }
            }
        }
    }
    for kind in &clean {
        if let Some(rest) = kind.strip_prefix(REDACT_PREFIX) {
            counts.entry(rest.to_string()).or_insert(0);
        }
    }
    let redactions: Vec<(String, i64)> = counts.into_iter().take(MAX_REDACTION_KINDS).collect();

    let mut tally = [0i64; COUNTED_DECISIONS.len()];
    for tool in array_of(summary.get("tool_decisions")).iter().filter(|t| t.is_object()) {
        if let Some(decision) = tool.get("decision").and_then(Value::as_str) {
            if let Some(slot) = COUNTED_DECISIONS.iter().position(|d| *d == decision) {
                tally[slot] += 1;
            }
        }
    }
    let tool_decisions: Vec<(&'static str, i64)> = COUNTED_DECISIONS.iter().zip(tally).filter(|(_, n)| *n > 0).map(|(d, n)| (*d, n)).collect();

    let approvals: BTreeSet<i64> = calls.iter().filter_map(|c| c.get("approval_id").and_then(|v| int_in(v, 1, 1_000_000_000))).collect();
    Some(Alert { event_id, ts, tags, rules, redactions, tool_decisions, approval_ids: approvals.into_iter().take(MAX_APPROVALS).collect() })
}

fn clip(text: String, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((byte, _)) => text[..byte].to_string(),
        None => text,
    }
}

/// The Telegram text for one alert. Plain text, assembled from whitelisted fields only.
pub fn format_message(alert: &Alert) -> String {
    let mut lines = vec![format!("NonceGate alert - event #{}", alert.event_id), format!("type: {}", alert.tags.join(", ")), format!("time: {}", alert.ts)];
    if !alert.rules.is_empty() {
        lines.push(format!("rules: {}", alert.rules.join(", ")));
    }
    if !alert.redactions.is_empty() {
        let items: Vec<String> = alert.redactions.iter().map(|(kind, n)| if *n != 0 { format!("{kind} x{n}") } else { kind.clone() }).collect();
        lines.push(format!("redacted: {}", items.join(", ")));
    }
    if !alert.tool_decisions.is_empty() {
        let items: Vec<String> = alert.tool_decisions.iter().map(|(decision, n)| format!("{decision} x{n}")).collect();
        lines.push(format!("tool calls: {}", items.join(", ")));
    }
    if !alert.approval_ids.is_empty() {
        let items: Vec<String> = alert.approval_ids.iter().map(|a| format!("#{a}")).collect();
        lines.push(format!("approvals: {}", items.join(", ")));
    }
    let notes: Vec<&str> = alert.tags.iter().map(|t| tag_note(t)).collect();
    lines.push(format!("note: {}", notes.join("; ")));
    clip(lines.join("\n"), MAX_TEXT)
}

/// One message that stands in for alerts beyond the per-poll cap: counts and an id range, nothing else.
pub fn format_overflow(first_id: i64, last_id: i64, tags: &BTreeMap<&str, i64>) -> String {
    let parts: Vec<String> = TAG_ORDER.iter().filter_map(|tag| tags.get(tag).filter(|n| **n != 0).map(|n| format!("{tag} x{n}"))).collect();
    clip(
        format!("NonceGate alert - more events\nevents #{first_id} to #{last_id} were not sent one by one\ncounts: {}\nreview them in the read-only report (/ui)", parts.join(", ")),
        MAX_TEXT,
    )
}

// ---------------------------------------------------------------------------------------------- errors / config

/// Bad or missing configuration. The message never contains a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ConfigError {}

fn config_err<T>(message: &str) -> Result<T, ConfigError> {
    Err(ConfigError(message.to_string()))
}

/// The NonceGate API could not be read. `status` is the HTTP status, or `None` for a connection problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerError {
    pub status: Option<u16>,
    pub what: String,
}

impl LedgerError {
    fn new(status: Option<u16>, what: impl Into<String>) -> Self {
        Self { status, what: what.into() }
    }
    pub fn fatal(&self) -> bool {
        matches!(self.status, Some(401 | 403 | 503))
    }
}
impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what)
    }
}
impl std::error::Error for LedgerError {}

/// A Telegram send failed. Carries a status and class names only, never a URL (the URL holds the bot token).
#[derive(Debug, Clone, PartialEq)]
pub struct TelegramError {
    pub status: Option<u16>,
    pub what: String,
    pub retry_after: Option<f64>,
}

impl TelegramError {
    fn new(status: Option<u16>, what: impl Into<String>, retry_after: Option<f64>) -> Self {
        Self { status, what: what.into(), retry_after }
    }
    /// The bot token or chat id is wrong: retrying cannot help.
    pub fn fatal(&self) -> bool {
        matches!(self.status, Some(401 | 403 | 404))
    }
    /// Telegram rejected this one message; the next one may be fine.
    pub fn skippable(&self) -> bool {
        self.status == Some(400)
    }
}
impl fmt::Display for TelegramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what)
    }
}
impl std::error::Error for TelegramError {}

#[derive(Clone)]
pub struct Config {
    pub bot_token: String,
    pub chat_id: String,
    pub base_url: String,
    pub api_token: String,
    pub state_file: PathBuf,
    pub interval_s: f64,
    pub max_alerts: i64,
    pub telegram_api_base: String,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("chat_id", &self.chat_id)
            .field("base_url", &self.base_url)
            .field("state_file", &self.state_file)
            .field("interval_s", &self.interval_s)
            .field("max_alerts", &self.max_alerts)
            .finish_non_exhaustive()
    }
}

const LOOPBACK: [&str; 3] = ["127.0.0.1", "localhost", "::1"];

/// Python's `str.splitlines()` line boundaries.
fn py_splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let is_break = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if !is_break {
            continue;
        }
        lines.push(&text[start..i]);
        start = i + c.len_utf8();
        if c == '\r' {
            if let Some(&(j, '\n')) = chars.peek() {
                chars.next();
                start = j + 1;
            }
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Load `KEY=VALUE` lines into `environ` without overriding what is already set. A missing file is fine.
pub fn load_env_file(path: &Path, environ: &mut HashMap<String, String>) -> Result<usize, ConfigError> {
    if !path.is_file() {
        return Ok(0);
    }
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return config_err("the env file cannot be read as UTF-8 text; check its permissions and encoding"),
    };
    let mut loaded = 0;
    for raw in py_splitlines(&text) {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains('=') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, mut value) = (key.trim(), value.trim());
        let quoted = value.chars().count() >= 2 && value.starts_with(['"', '\'']) && value.chars().next() == value.chars().last();
        if quoted {
            let inner = &value[1..value.len() - 1];
            value = inner;
        } else if let Some((head, _)) = value.split_once(" #") {
            value = head.trim_end();
        }
        if !key.is_empty() && !environ.contains_key(key) {
            environ.insert(key.to_string(), value.to_string());
            loaded += 1;
        }
    }
    Ok(loaded)
}

/// `{:g}` for the bounds in error messages.
fn fmt_g(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

fn env_number(env: &HashMap<String, String>, key: &str, default: f64, low: f64, high: f64) -> Result<f64, ConfigError> {
    let raw = env.get(key).map_or("", |s| s.trim());
    if raw.is_empty() {
        return Ok(default);
    }
    let Ok(value) = raw.parse::<f64>() else {
        return Err(ConfigError(format!("{key} must be a number")));
    };
    if !(low <= value && value <= high) {
        return Err(ConfigError(format!("{key} must be between {} and {}", fmt_g(low), fmt_g(high))));
    }
    Ok(value)
}

/// The host part of an `http(s)://` URL, lower-cased, or `None` if the URL is not usable. Like Python's
/// `urlsplit(...).hostname`, except that a URL carrying `user:pass@` is refused outright.
fn url_hostname(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    let rest = lower.strip_prefix("http://").or_else(|| lower.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.chars().any(char::is_whitespace) {
        return None;
    }
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split_once(']')?.0
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
            Some(_) => return None,
            None => authority,
        }
    };
    (!host.is_empty()).then(|| host.to_string())
}

fn expanduser(path: &str) -> PathBuf {
    if path == "~" || path.starts_with("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            let mut base = PathBuf::from(home);
            if let Some(rest) = path.strip_prefix("~/") {
                base.push(rest);
            }
            return base;
        }
    }
    PathBuf::from(path)
}

fn first_non_empty<'a>(options: &[Option<&'a str>]) -> Option<&'a str> {
    options.iter().flatten().copied().find(|s| !s.is_empty())
}

/// Build the configuration from the environment, with command-line overrides. Error messages name variables, never values.
pub fn load_config(args: &Args, env: &HashMap<String, String>, need_telegram: bool) -> Result<Config, ConfigError> {
    let base_raw = first_non_empty(&[args.base_url.as_deref(), env.get("NONCEGATE_BASE_URL").map(String::as_str)]).unwrap_or(DEFAULT_BASE_URL);
    let base_url = base_raw.trim().trim_end_matches('/').to_string();
    let Some(hostname) = url_hostname(&base_url) else {
        return config_err("NONCEGATE_BASE_URL must be an http:// or https:// URL");
    };
    if !LOOPBACK.contains(&hostname.as_str()) && !args.allow_remote {
        return config_err("NONCEGATE_BASE_URL is not a loopback address; the API token would leave this machine. Pass --allow-remote if that is intended");
    }

    let api_token = env.get("NONCEGATE_API_TOKEN").map_or("", |s| s.trim()).to_string();
    if api_token.is_empty() {
        return config_err("NONCEGATE_API_TOKEN is not set (the same value as GUARDRAIL_API_TOKEN)");
    }

    let bot_token = env.get("TELEGRAM_BOT_TOKEN").map_or("", |s| s.trim()).to_string();
    let chat_id = env.get("TELEGRAM_CHAT_ID").map_or("", |s| s.trim()).to_string();
    if need_telegram {
        if !BOT_TOKEN_SHAPE.is_match(&bot_token) {
            return config_err("TELEGRAM_BOT_TOKEN is missing or not in the form <digits>:<letters>");
        }
        if !CHAT_ID_SHAPE.is_match(&chat_id) {
            return config_err("TELEGRAM_CHAT_ID is missing or is not a numeric chat id (or @channelname)");
        }
    }

    let telegram_api_base = match env.get(TELEGRAM_API_BASE_ENV).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => TELEGRAM_API.to_string(),
        Some(over) => {
            let loopback = url_hostname(over).is_some_and(|h| LOOPBACK.contains(&h.as_str())) && over.to_ascii_lowercase().starts_with("http://");
            if !loopback {
                return config_err("NONCEGATE_TELEGRAM_API_BASE is a test hook and only accepts an http:// loopback address");
            }
            over.trim_end_matches('/').to_string()
        }
    };

    let state_raw = first_non_empty(&[args.state_file.as_deref(), env.get("WATCHER_STATE_FILE").map(String::as_str)]).unwrap_or(DEFAULT_STATE_FILE);
    let state_file = expanduser(state_raw);
    let interval_s = match args.interval {
        Some(v) => v,
        None => env_number(env, "WATCHER_POLL_INTERVAL_S", DEFAULT_INTERVAL_S, 1.0, 3600.0)?,
    };
    if !(1.0..=3600.0).contains(&interval_s) {
        return config_err("the poll interval must be between 1 and 3600 seconds");
    }
    let max_alerts = match args.max_alerts {
        Some(v) => v,
        None => env_number(env, "WATCHER_MAX_ALERTS_PER_POLL", DEFAULT_MAX_ALERTS as f64, 1.0, 100.0)? as i64,
    };
    if !(1..=100).contains(&max_alerts) {
        return config_err("--max-alerts must be between 1 and 100");
    }
    Ok(Config { bot_token, chat_id, base_url, api_token, state_file, interval_s, max_alerts, telegram_api_base })
}

// ---------------------------------------------------------------------------------------------- state

/// The cursor: the newest event id already handled. Written atomically (temp file + rename), owner-only.
pub struct StateFile {
    pub path: PathBuf,
}

impl StateFile {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// The saved cursor, or `None` if there is no state file yet. `ConfigError` if it is unreadable or invalid.
    pub fn load(&self) -> Result<Option<i64>, ConfigError> {
        let raw = match std::fs::read(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return config_err("the state file cannot be read; check its permissions"),
        };
        let invalid = || ConfigError("the state file is not valid; delete it to start again from the newest event".to_string());
        let data: Value = serde_json::from_slice(&raw).map_err(|_| invalid())?;
        data.get("last_id").and_then(|v| int_in(v, 0, i64::MAX)).map(Some).ok_or_else(invalid)
    }

    pub fn save(&self, last_id: i64) -> std::io::Result<()> {
        let parent = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        std::fs::create_dir_all(&parent)?;
        let name = self.path.file_name().map_or_else(|| "state".to_string(), |n| n.to_string_lossy().into_owned());
        let body = format!("{{\"version\": {STATE_VERSION}, \"last_id\": {last_id}}}");
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        let mut attempt = 0u32;
        loop {
            let tmp = parent.join(format!("{name}.{}-{nanos:09}-{attempt}.tmp", std::process::id()));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = match options.open(&tmp) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let written = file.write_all(body.as_bytes()).and_then(|()| file.sync_all()).and_then(|()| {
                drop(file);
                std::fs::rename(&tmp, &self.path)
            });
            if written.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            return written;
        }
    }
}

// ---------------------------------------------------------------------------------------------- output plumbing

/// A cloneable, thread-safe writer handle (stdout, stderr or an in-memory buffer in tests).
#[derive(Clone)]
pub struct SharedWriter(Arc<Mutex<Box<dyn Write + Send>>>);

impl SharedWriter {
    pub fn new(inner: impl Write + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(inner))))
    }
    pub fn stdout() -> Self {
        Self::new(std::io::stdout())
    }
    pub fn stderr() -> Self {
        Self::new(std::io::stderr())
    }
}

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).flush()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warning,
    Error,
}

/// Line logger on the error stream. Belt and braces: if a secret ever reached a log line, it is masked.
pub struct Logger {
    sink: SharedWriter,
    level: Level,
    secrets: Vec<String>,
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn utc_stamp() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = i64::try_from(now.as_secs()).unwrap_or(0);
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", rem / 3600, rem % 3600 / 60, rem % 60, now.subsec_millis())
}

impl Logger {
    pub fn new(sink: SharedWriter, level: Level, secrets: &[&str]) -> Self {
        Self { sink, level, secrets: secrets.iter().filter(|s| !s.is_empty()).map(|s| (*s).to_string()).collect() }
    }

    pub fn log(&self, level: Level, message: &str) {
        if level < self.level {
            return;
        }
        let mut message = message.to_string();
        for secret in &self.secrets {
            message = message.replace(secret.as_str(), "***");
        }
        let name = match level {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warning => "WARNING",
            Level::Error => "ERROR",
        };
        let mut sink = self.sink.clone();
        let _ = writeln!(sink, "{} {name} {message}", utc_stamp());
        let _ = sink.flush();
    }
    pub fn info(&self, message: &str) {
        self.log(Level::Info, message);
    }
    pub fn warning(&self, message: &str) {
        self.log(Level::Warning, message);
    }
    pub fn error(&self, message: &str) {
        self.log(Level::Error, message);
    }
}

// ---------------------------------------------------------------------------------------------- NonceGate API

/// Short class name of a transport error. Never `Display`: those strings can carry a URL (and with it a token).
fn error_class(err: &ureq::Error) -> &'static str {
    match err {
        ureq::Error::Timeout(_) => "Timeout",
        ureq::Error::HostNotFound => "HostNotFound",
        ureq::Error::ConnectionFailed => "ConnectionFailed",
        ureq::Error::Io(e) => match e.kind() {
            std::io::ErrorKind::ConnectionRefused => "ConnectionRefusedError",
            std::io::ErrorKind::TimedOut => "TimeoutError",
            std::io::ErrorKind::ConnectionReset => "ConnectionResetError",
            _ => "OSError",
        },
        ureq::Error::Protocol(_) => "ProtocolError",
        ureq::Error::BadUri(_) => "BadUri",
        ureq::Error::Http(_) => "HttpError",
        _ => "TransportError",
    }
}

/// An agent that never follows a redirect (the bearer token must only ever go to the configured address).
fn agent(timeout: Duration, use_env_proxy: bool) -> ureq::Agent {
    let mut builder = ureq::Agent::config_builder().max_redirects(0).http_status_as_error(false).timeout_global(Some(timeout)).user_agent("noncegate-telegram-watcher");
    if !use_env_proxy {
        builder = builder.proxy(None);
    }
    builder.build().into()
}

fn read_limited(body: &mut ureq::Body) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = body.as_reader().take(MAX_RESPONSE_BYTES).read_to_end(&mut buf);
    buf
}

fn urlencode_component(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => out.push(char::from(b)),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Read-only access to `GET /v1/ledger` (and one event's detail, fetched without bodies).
pub struct LedgerClient {
    agent: ureq::Agent,
    base_url: String,
    token: String,
}

impl LedgerClient {
    pub fn new(base_url: &str, token: &str) -> Self {
        // No environment proxy here: it would receive the API token.
        Self { agent: agent(LEDGER_TIMEOUT, false), base_url: base_url.trim_end_matches('/').to_string(), token: token.to_string() }
    }

    fn fetch(&self, path: &str, params: &[(&str, String)]) -> Result<Value, LedgerError> {
        let query: Vec<String> = params.iter().map(|(k, v)| format!("{}={}", urlencode_component(k), urlencode_component(v))).collect();
        let url = if query.is_empty() { format!("{}{path}", self.base_url) } else { format!("{}{path}?{}", self.base_url, query.join("&")) };
        let request = self.agent.get(&url).header("Authorization", format!("Bearer {}", self.token)).header("Accept", "application/json");
        let mut response = match request.call() {
            Ok(r) => r,
            Err(e) => return Err(LedgerError::new(None, format!("cannot reach NonceGate ({})", error_class(&e)))),
        };
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(LedgerError::new(Some(status), format!("NonceGate answered HTTP {status}")));
        }
        let bytes = read_limited(response.body_mut());
        serde_json::from_slice(&bytes).map_err(|_| LedgerError::new(None, "NonceGate sent a reply that is not JSON"))
    }

    /// One newest-first page and the `next_before_id` cursor (`None` once the page is not full).
    pub fn list_events(&self, limit: usize, before_id: Option<i64>) -> Result<(Vec<Value>, Option<i64>), LedgerError> {
        let mut params = vec![("limit", limit.to_string())];
        if let Some(before) = before_id {
            params.push(("before_id", before.to_string()));
        }
        let page = self.fetch("/v1/ledger", &params)?;
        let Some(data) = page.get("data").and_then(Value::as_array) else {
            return Err(LedgerError::new(None, "unexpected reply from /v1/ledger"));
        };
        let events = data.iter().filter(|e| e.is_object() && e.get("id").and_then(|v| int_in(v, 1, 1_000_000_000)).is_some()).cloned().collect();
        Ok((events, page.get("next_before_id").and_then(|v| int_in(v, 1, 1_000_000_000))))
    }

    /// One event without request/response bodies or tool arguments, or `None` if it cannot be had.
    pub fn event_detail(&self, event_id: i64) -> Result<Option<Value>, LedgerError> {
        match self.fetch(&format!("/v1/ledger/{event_id}"), &[("bodies", "false".to_string())]) {
            Ok(detail) => Ok(detail.is_object().then_some(detail)),
            Err(e) if e.fatal() => Err(e),
            Err(_) => Ok(None),
        }
    }
}

// ---------------------------------------------------------------------------------------------- Telegram

/// JSON string literal with every non-ASCII character escaped, like Python's `json.dumps(ensure_ascii=True)`.
fn json_ascii_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// The `sendMessage` request body: plain text, no `parse_mode`, no markup, no buttons.
pub fn telegram_body(chat_id: &str, text: &str) -> String {
    format!("{{\"chat_id\": {}, \"text\": {}, \"disable_web_page_preview\": true}}", json_ascii_string(chat_id), json_ascii_string(&clip(text.to_string(), MAX_TEXT)))
}

pub trait Notifier {
    fn send(&mut self, text: &str) -> Result<(), TelegramError>;
}

/// `sendMessage` and nothing else. The bot token lives only in the request URL and is never logged.
pub struct TelegramClient {
    url: String,
    chat_id: String,
    agent: ureq::Agent,
}

impl TelegramClient {
    pub fn new(bot_token: &str, chat_id: &str, api_base: &str) -> Self {
        Self { url: format!("{}/bot{bot_token}/sendMessage", api_base.trim_end_matches('/')), chat_id: chat_id.to_string(), agent: agent(TELEGRAM_TIMEOUT, api_base.starts_with("https://")) }
    }
}

impl Notifier for TelegramClient {
    fn send(&mut self, text: &str) -> Result<(), TelegramError> {
        let body = telegram_body(&self.chat_id, text);
        let request = self.agent.post(&self.url).header("Content-Type", "application/json");
        let mut response = match request.send(body.as_bytes()) {
            Ok(r) => r,
            Err(e) => return Err(TelegramError::new(None, format!("cannot reach Telegram ({})", error_class(&e)), None)),
        };
        let status = response.status().as_u16();
        if status == 200 {
            return Ok(());
        }
        let reply = read_limited(response.body_mut());
        let retry_after = serde_json::from_slice::<Value>(&reply)
            .ok()
            .and_then(|v| v.get("parameters").and_then(|p| p.get("retry_after")).and_then(Value::as_f64));
        Err(TelegramError::new(Some(status), format!("Telegram answered HTTP {status}"), retry_after))
    }
}

/// `--dry-run`: show the message instead of sending it.
pub struct PrintNotifier {
    out: SharedWriter,
}

impl Notifier for PrintNotifier {
    fn send(&mut self, text: &str) -> Result<(), TelegramError> {
        let _ = writeln!(self.out, "{text}\n---");
        let _ = self.out.flush();
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------- the watcher

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PollResult {
    pub new_events: usize,
    pub alerts_sent: usize,
    pub skipped: usize,
    pub overflow: usize,
    pub baselined: bool,
    pub error: Option<String>,
    pub fatal: bool,
    pub retry_after: Option<f64>,
}

impl PollResult {
    pub fn ok(&self) -> bool {
        self.error.is_none()
    }
}

enum PollError {
    Config(ConfigError),
    Ledger(LedgerError),
    /// The cursor cannot be written: retrying cannot help.
    State(String),
}

impl From<ConfigError> for PollError {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}
impl From<LedgerError> for PollError {
    fn from(e: LedgerError) -> Self {
        Self::Ledger(e)
    }
}

#[derive(PartialEq, Eq)]
enum Outcome {
    Sent,
    Skipped,
    Stop,
}

fn event_id_of(event: &Value) -> i64 {
    event.get("id").and_then(Value::as_i64).unwrap_or(0)
}

pub struct Watcher {
    ledger: LedgerClient,
    notifier: Box<dyn Notifier>,
    state: StateFile,
    max_alerts: usize,
    from_start: bool,
    persist: bool,
    send_delay_s: f64,
    sleep: Box<dyn Fn(f64)>,
    log: Rc<Logger>,
    sent_any: bool,
}

impl Watcher {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ledger: LedgerClient,
        notifier: Box<dyn Notifier>,
        state: StateFile,
        max_alerts: i64,
        from_start: bool,
        persist: bool,
        sleep: Box<dyn Fn(f64)>,
        log: Rc<Logger>,
    ) -> Self {
        Self {
            ledger,
            notifier,
            state,
            max_alerts: usize::try_from(max_alerts).unwrap_or(1).max(1),
            from_start,
            persist,
            send_delay_s: SEND_DELAY_S,
            sleep,
            log,
            sent_any: false,
        }
    }

    fn save(&self, last_id: i64) -> Result<(), PollError> {
        if self.persist {
            self.state.save(last_id).map_err(|_| PollError::State("the state file cannot be written; check its permissions".to_string()))?;
        }
        Ok(())
    }

    /// Every event with an id above `cursor`, oldest first. Pages newest-first until it reaches the cursor.
    fn newer_than(&self, cursor: i64, first_page: Vec<Value>, first_next: Option<i64>) -> Result<Vec<Value>, LedgerError> {
        let mut found: Vec<Value> = Vec::new();
        let (mut page, mut next_before) = (first_page, first_next);
        for number in 0..MAX_PAGES {
            found.extend(page.iter().filter(|e| event_id_of(e) > cursor).cloned());
            let reached = match page.last() {
                Some(last) => event_id_of(last) <= cursor,
                None => true,
            };
            let Some(before) = next_before else { break };
            if reached {
                break;
            }
            if number == MAX_PAGES - 1 {
                self.log.warning(&format!("more than {} events behind the cursor; the oldest ones are skipped", FIRST_PAGE + (MAX_PAGES - 1) * PAGE_LIMIT));
                break;
            }
            (page, next_before) = self.ledger.list_events(PAGE_LIMIT, Some(before))?;
        }
        found.sort_by_key(event_id_of);
        Ok(found)
    }

    pub fn poll_once(&mut self) -> Result<PollResult, ConfigError> {
        let mut result = PollResult::default();
        match self.poll(&mut result) {
            Ok(()) => {}
            Err(PollError::Config(e)) => return Err(e),
            Err(PollError::Ledger(e)) => {
                result.error = Some(e.to_string());
                result.fatal = e.fatal();
            }
            Err(PollError::State(message)) => {
                result.error = Some(message);
                result.fatal = true;
            }
        }
        Ok(result)
    }

    fn poll(&mut self, result: &mut PollResult) -> Result<(), PollError> {
        let cursor = self.state.load()?;
        let (first_page, first_next) = self.ledger.list_events(FIRST_PAGE, None)?;
        let head = first_page.iter().map(event_id_of).max().unwrap_or(0);

        let cursor = match cursor {
            None if !self.from_start => {
                self.save(head)?;
                result.baselined = true;
                self.log.info(&format!("no state file yet: cursor set to the newest event (#{head}); alerts start with the next event"));
                return Ok(());
            }
            None => 0,
            Some(c) if head < c => {
                self.save(head)?;
                result.baselined = true;
                self.log.warning(&format!("the ledger's newest event (#{head}) is behind the saved cursor (#{c}); the ledger was replaced. Cursor reset, nothing is replayed"));
                return Ok(());
            }
            Some(c) => c,
        };

        let new = self.newer_than(cursor, first_page, first_next)?;
        result.new_events = new.len();
        let alerts: Vec<&Value> = new.iter().filter(|e| !classify(e).is_empty()).collect();
        let split = alerts.len().min(self.max_alerts);
        let (direct, rest) = alerts.split_at(split);

        for event in direct {
            let id = event_id_of(event);
            let detail = self.ledger.event_detail(id)?;
            let Some(alert) = build_alert(event, detail.as_ref()) else { continue };
            match self.deliver(&format_message(&alert), id, result) {
                Outcome::Stop => return Ok(()),
                Outcome::Sent => result.alerts_sent += 1,
                Outcome::Skipped => result.skipped += 1,
            }
            self.save(id)?;
        }

        if let (Some(first), Some(last)) = (rest.first(), rest.last()) {
            let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
            for event in rest {
                for tag in classify(event) {
                    *counts.entry(tag).or_insert(0) += 1;
                }
            }
            let text = format_overflow(event_id_of(first), event_id_of(last), &counts);
            if self.deliver(&text, event_id_of(first), result) == Outcome::Stop {
                return Ok(());
            }
            result.overflow = rest.len();
        }
        if let Some(last) = new.last() {
            self.save(event_id_of(last))?;
        }
        Ok(())
    }

    /// Send one message: `Sent`, `Skipped` (Telegram rejected just this one) or `Stop` (cursor stays, retried next poll).
    fn deliver(&mut self, text: &str, event_id: i64, result: &mut PollResult) -> Outcome {
        if self.sent_any && self.send_delay_s > 0.0 {
            (self.sleep)(self.send_delay_s);
        }
        match self.notifier.send(text) {
            Ok(()) => {
                self.sent_any = true;
                Outcome::Sent
            }
            Err(e) if e.skippable() => {
                self.log.error(&format!("Telegram rejected the message for event #{event_id} (HTTP {}); skipping that event", e.status.unwrap_or(0)));
                Outcome::Skipped
            }
            Err(e) => {
                result.error = Some(e.to_string());
                result.fatal = e.fatal();
                result.retry_after = e.retry_after;
                Outcome::Stop
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------- command line

/// Set by SIGINT/SIGTERM (or a test); the poll loop waits on it between polls.
#[derive(Clone, Default)]
pub struct StopFlag(Arc<(Mutex<bool>, Condvar)>);

impl StopFlag {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set(&self) {
        let (lock, cv) = &*self.0;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cv.notify_all();
    }
    pub fn is_set(&self) -> bool {
        *self.0 .0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Wait up to `seconds`; true if the flag was set.
    pub fn wait(&self, seconds: f64) -> bool {
        let seconds = if seconds.is_finite() { seconds.clamp(0.0, 86_400.0) } else { 0.0 };
        let (lock, cv) = &*self.0;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _) = cv.wait_timeout_while(guard, Duration::from_secs_f64(seconds), |stopped| !*stopped).unwrap_or_else(PoisonError::into_inner);
        *guard
    }
}

/// Everything `run_with` touches outside the process: output streams, the pause between sends and the stop flag.
pub struct Io {
    pub out: SharedWriter,
    pub err: SharedWriter,
    pub sleep: Box<dyn Fn(f64)>,
    pub stop: StopFlag,
    /// Install SIGINT/SIGTERM handlers in continuous mode (the real process does; tests do not).
    pub handle_signals: bool,
}

impl Io {
    pub fn stdio() -> Self {
        Self {
            out: SharedWriter::stdout(),
            err: SharedWriter::stderr(),
            sleep: Box::new(|s| std::thread::sleep(Duration::from_secs_f64(s.clamp(0.0, 60.0)))),
            stop: StopFlag::new(),
            handle_signals: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Args {
    pub once: bool,
    pub dry_run: bool,
    pub from_start: bool,
    pub env_file: Option<String>,
    pub base_url: Option<String>,
    pub allow_remote: bool,
    pub state_file: Option<String>,
    pub interval: Option<f64>,
    pub max_alerts: Option<i64>,
    pub verbose: bool,
}

#[derive(Debug, PartialEq)]
pub enum Parsed {
    Help,
    Run(Args),
}

const USAGE: &str = "usage: noncegate watch-telegram [-h] [--once] [--dry-run] [--from-start] [--env-file ENV_FILE]\n                               [--base-url BASE_URL] [--allow-remote] [--state-file STATE_FILE]\n                               [--interval INTERVAL] [--max-alerts MAX_ALERTS] [-v]\n";

const HELP: &str = "
Poll the local NonceGate ledger and send de-identified Telegram alerts for anomalous events.

options:
  -h, --help            show this help message and exit
  --once                poll one time and exit (for cron and tests)
  --dry-run             print the messages instead of sending them; never writes the state file; needs no Telegram settings
  --from-start          on the first run (no state file), alert on existing anomalous events instead of starting from the newest
  --env-file ENV_FILE   KEY=VALUE file to read (default: ./.env.telegram-watcher if present)
  --base-url BASE_URL   NonceGate address (default http://127.0.0.1:8180)
  --allow-remote        allow a non-loopback NonceGate address (the API token will be sent there)
  --state-file STATE_FILE
                        cursor file (default data/telegram-watcher.state.json)
  --interval INTERVAL   seconds between polls (default 15)
  --max-alerts MAX_ALERTS
                        individual messages per poll before the rest are summarised (default 10)
  -v, --verbose         log at debug level

Settings come from the environment (or --env-file): TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, NONCEGATE_BASE_URL, NONCEGATE_API_TOKEN, WATCHER_STATE_FILE, WATCHER_POLL_INTERVAL_S, WATCHER_MAX_ALERTS_PER_POLL. See .env.telegram-watcher.example.
";

/// `(name, takes a value)` for every long option.
const LONG_OPTIONS: [(&str, bool); 10] = [
    ("--help", false),
    ("--once", false),
    ("--dry-run", false),
    ("--from-start", false),
    ("--env-file", true),
    ("--base-url", true),
    ("--allow-remote", false),
    ("--state-file", true),
    ("--interval", true),
    ("--max-alerts", true),
];

fn looks_like_negative_number(token: &str) -> bool {
    token.strip_prefix('-').is_some_and(|rest| !rest.is_empty() && rest.parse::<f64>().is_ok() && rest.chars().next().is_some_and(|c| c.is_ascii_digit() || c == '.'))
}

/// Parse the arguments after `watch-telegram` the way the Python script's `argparse` does (including `--opt=value`
/// and unambiguous prefixes such as `--max`). `Err` carries the message for exit code 2.
pub fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut parsed = Args::default();
    let mut unrecognized: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        i += 1;
        let (name, inline): (String, Option<String>) = if token == "-h" {
            ("--help".into(), None)
        } else if token == "-v" {
            ("--verbose".into(), None)
        } else if token.starts_with("--") && token.len() > 2 {
            let (given, value) = match token.split_once('=') {
                Some((g, v)) => (g, Some(v.to_string())),
                None => (token.as_str(), None),
            };
            if given == "--verbose" {
                ("--verbose".into(), value)
            } else {
                let exact = LONG_OPTIONS.iter().find(|(n, _)| *n == given);
                let matches: Vec<&str> = match exact {
                    Some((n, _)) => vec![*n],
                    None => LONG_OPTIONS.iter().map(|(n, _)| *n).chain(["--verbose"]).filter(|n| n.starts_with(given)).collect(),
                };
                match matches.as_slice() {
                    [] => {
                        unrecognized.push(token.clone());
                        continue;
                    }
                    [one] => ((*one).to_string(), value),
                    many => return Err(format!("ambiguous option: {given} could match {}", many.join(", "))),
                }
            }
        } else {
            unrecognized.push(token.clone());
            continue;
        };
        let takes_value = LONG_OPTIONS.iter().find(|(n, _)| *n == name).is_some_and(|(_, v)| *v);
        let value = if takes_value {
            match inline {
                Some(v) => Some(v),
                None => match args.get(i) {
                    Some(next) if !next.starts_with('-') || next == "-" || looks_like_negative_number(next) => {
                        i += 1;
                        Some(next.clone())
                    }
                    _ => return Err(format!("argument {name}: expected one argument")),
                },
            }
        } else if let Some(v) = inline {
            return Err(format!("argument {name}: ignored explicit argument '{v}'"));
        } else {
            None
        };
        match (name.as_str(), value) {
            ("--help", _) => return Ok(Parsed::Help),
            ("--once", _) => parsed.once = true,
            ("--dry-run", _) => parsed.dry_run = true,
            ("--from-start", _) => parsed.from_start = true,
            ("--allow-remote", _) => parsed.allow_remote = true,
            ("--verbose", _) => parsed.verbose = true,
            ("--env-file", v) => parsed.env_file = v,
            ("--base-url", v) => parsed.base_url = v,
            ("--state-file", v) => parsed.state_file = v,
            ("--interval", Some(v)) => parsed.interval = Some(v.trim().parse::<f64>().map_err(|_| format!("argument --interval: invalid float value: '{v}'"))?),
            ("--max-alerts", Some(v)) => parsed.max_alerts = Some(v.trim().parse::<i64>().map_err(|_| format!("argument --max-alerts: invalid int value: '{v}'"))?),
            _ => {}
        }
    }
    if !unrecognized.is_empty() {
        return Err(format!("unrecognized arguments: {}", unrecognized.join(" ")));
    }
    Ok(Parsed::Run(parsed))
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = async {
            match term.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// SIGINT/SIGTERM set the stop flag (a clean exit after the current poll); a second signal exits immediately.
fn install_signal_handlers(stop: &StopFlag) {
    let stop = stop.clone();
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
        runtime.block_on(async {
            wait_for_signal().await;
            stop.set();
            wait_for_signal().await;
        });
        std::process::exit(130);
    });
}

fn out_line(stream: &SharedWriter, text: &str) {
    let mut stream = stream.clone();
    let _ = writeln!(stream, "{text}");
    let _ = stream.flush();
}

/// Entry point of `noncegate watch-telegram`. `args` is everything after the subcommand word.
/// Exit codes: 0 ok, 1 a poll failed (`--once`) or a fatal error stopped the loop, 2 configuration error.
pub fn run(args: &[String]) -> i32 {
    let env: HashMap<String, String> = std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect();
    run_with(args, env, true, Io::stdio())
}

/// [`run`] with the environment and I/O injected. `default_env_file` also reads `./.env.telegram-watcher`.
pub fn run_with(args: &[String], mut env: HashMap<String, String>, default_env_file: bool, io: Io) -> i32 {
    let parsed = match parse_args(args) {
        Ok(Parsed::Help) => {
            let mut out = io.out.clone();
            let _ = write!(out, "{USAGE}{HELP}");
            let _ = out.flush();
            return 0;
        }
        Ok(Parsed::Run(parsed)) => parsed,
        Err(message) => {
            let mut err = io.err.clone();
            let _ = writeln!(err, "{USAGE}noncegate watch-telegram: error: {message}");
            let _ = err.flush();
            return 2;
        }
    };
    let config_error = |e: &ConfigError| out_line(&io.err, &format!("configuration error: {e}"));

    let env_file = first_non_empty(&[parsed.env_file.as_deref()]).or(default_env_file.then_some(DEFAULT_ENV_FILE));
    if let Some(file) = env_file {
        if let Err(e) = load_env_file(&expanduser(file), &mut env) {
            config_error(&e);
            return 2;
        }
    }
    let config = match load_config(&parsed, &env, !parsed.dry_run) {
        Ok(config) => config,
        Err(e) => {
            config_error(&e);
            return 2;
        }
    };

    let level = if parsed.verbose { Level::Debug } else { Level::Info };
    let log = Rc::new(Logger::new(io.err.clone(), level, &[&config.bot_token, &config.api_token]));
    let ledger = LedgerClient::new(&config.base_url, &config.api_token);
    let notifier: Box<dyn Notifier> = if parsed.dry_run {
        Box::new(PrintNotifier { out: io.out.clone() })
    } else {
        Box::new(TelegramClient::new(&config.bot_token, &config.chat_id, &config.telegram_api_base))
    };
    let state = StateFile::new(config.state_file.clone());
    // A dry run starts from the beginning when there is no state yet (otherwise it would have nothing to show).
    let from_start = parsed.from_start
        || (parsed.dry_run
            && match state.load() {
                Ok(cursor) => cursor.is_none(),
                Err(e) => {
                    config_error(&e);
                    return 2;
                }
            });
    let mut watcher = Watcher::new(ledger, notifier, state, config.max_alerts, from_start, !parsed.dry_run, io.sleep, Rc::clone(&log));

    if !parsed.once && io.handle_signals {
        install_signal_handlers(&io.stop);
    }
    let mut failures: i32 = 0;
    loop {
        let result = match watcher.poll_once() {
            Ok(result) => result,
            Err(e) => {
                config_error(&e);
                return 2;
            }
        };
        if result.ok() {
            failures = 0;
            if result.alerts_sent > 0 || result.overflow > 0 {
                let more = if result.overflow > 0 { format!(" and a summary of {} more", result.overflow) } else { String::new() };
                log.info(&format!("sent {} alert(s){more}", result.alerts_sent));
            }
        } else {
            failures = failures.saturating_add(1);
            log.error(&format!("poll failed: {}", result.error.as_deref().unwrap_or("unknown error")));
            if result.fatal {
                log.error("this will not fix itself (check the tokens and the chat id); stopping");
                return 1;
            }
        }
        if parsed.once {
            return i32::from(!result.ok());
        }
        let wait = if result.ok() {
            config.interval_s
        } else {
            (config.interval_s * 2f64.powi(failures.min(30))).max(result.retry_after.unwrap_or(0.0)).min(MAX_BACKOFF_S)
        };
        if io.stop.wait(wait) {
            return 0;
        }
    }
}
