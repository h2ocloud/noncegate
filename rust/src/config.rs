//! Runtime configuration, read once from the environment (same variable names as the Python build).
//!
//! Fail-closed posture: no usable API token means every authenticated endpoint refuses; the service
//! binds `127.0.0.1` unless told otherwise; invalid enum values abort start-up instead of silently
//! falling back to a weaker policy.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::Path;

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 8180;
/// A token shorter than this is treated as "not configured".
pub const MIN_TOKEN_LENGTH: usize = 16;

const PLACEHOLDER_PREFIXES: &[&str] = &[
    "change", "replace", "your", "example", "placeholder", "xxxx", "todo", "password", "secret", "token", "test", "paste", "insert", "enter", "fill",
    "generate", "dummy", "sample", "default", "none", "null",
];
const INJECTION_MODES: &[&str] = &["block", "degrade", "flag"];
const USER_INJECTION_MODES: &[&str] = &["block", "degrade", "flag", "ignore"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ConfigError {}

fn py_strip(s: &str) -> &str {
    s.trim_matches(crate::jsonx::py_isspace)
}

/// A token is usable when it is long enough and not an obvious placeholder.
pub fn is_usable_token(token: &str) -> bool {
    let token = py_strip(token);
    if token.chars().count() < MIN_TOKEN_LENGTH {
        return false;
    }
    let lowered = token.to_lowercase();
    let lowered = lowered.trim_start_matches(['<', '[', '{', '_', '-']);
    !PLACEHOLDER_PREFIXES.iter().any(|p| lowered.starts_with(p))
}

/// Load `KEY=VALUE` lines from `path` into `target` without overriding. Returns how many were set.
/// A missing file is not an error. Supports `#` comments, blank lines, an optional `export` prefix and
/// single or double quotes around the value. There is no interpolation.
pub fn load_dotenv_into(path: &Path, target: &mut HashMap<String, String>) -> usize {
    let Ok(text) = std::fs::read(path) else { return 0 };
    let text = String::from_utf8_lossy(&text);
    let mut loaded = 0;
    for raw in text.lines() {
        let mut line = py_strip(raw);
        if line.is_empty() || line.starts_with('#') || !line.contains('=') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start_matches(crate::jsonx::py_isspace);
        }
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        let key = py_strip(key);
        let mut value = py_strip(value).to_string();
        let b = value.as_bytes();
        if b.len() >= 2 && b[0] == b[b.len() - 1] && (b[0] == b'"' || b[0] == b'\'') {
            value = value[1..value.len() - 1].to_string();
        } else if let Some((head, _)) = value.split_once(" #") {
            value = head.trim_end_matches(crate::jsonx::py_isspace).to_string();
        }
        if !key.is_empty() && !target.contains_key(key) {
            target.insert(key.to_string(), value);
            loaded += 1;
        }
    }
    loaded
}

/// Load a `.env` file into the process environment without overriding variables that are already set.
pub fn load_dotenv(path: &str) -> usize {
    let mut vars: HashMap<String, String> = std::env::vars().collect();
    let before: BTreeSet<String> = vars.keys().cloned().collect();
    let n = load_dotenv_into(Path::new(path), &mut vars);
    for (k, v) in vars {
        if !before.contains(&k) {
            // Single-threaded at start-up, before the runtime exists.
            std::env::set_var(k, v);
        }
    }
    n
}

fn parse_bool(env: &HashMap<String, String>, key: &str, default: bool) -> Result<bool, ConfigError> {
    let Some(raw) = env.get(key) else { return Ok(default) };
    match raw.trim().to_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        _ => Err(ConfigError(format!("{key} must be a boolean (true/false), got {}", crate::jsonx::py_repr(&raw.clone().into())))),
    }
}

fn parse_int(env: &HashMap<String, String>, key: &str, default: i64, min: i64, max: i64) -> Result<i64, ConfigError> {
    let raw = match env.get(key) {
        Some(r) if !py_strip(r).is_empty() => r,
        _ => return Ok(default),
    };
    let text = py_strip(raw).replace('_', "");
    let value: i64 = text.parse().map_err(|_| ConfigError(format!("{key} must be an integer, got {}", crate::jsonx::py_repr(&raw.clone().into()))))?;
    if !(min..=max).contains(&value) {
        return Err(ConfigError(format!("{key} must be between {min} and {max}, got {value}")));
    }
    Ok(value)
}

fn parse_float(env: &HashMap<String, String>, key: &str, default: f64, min: f64, max: f64) -> Result<f64, ConfigError> {
    let raw = match env.get(key) {
        Some(r) if !py_strip(r).is_empty() => r,
        _ => return Ok(default),
    };
    let value: f64 = py_strip(raw).parse().map_err(|_| ConfigError(format!("{key} must be a number, got {}", crate::jsonx::py_repr(&raw.clone().into()))))?;
    if value.is_nan() || !(min..=max).contains(&value) {
        return Err(ConfigError(format!("{key} must be between {min} and {max}, got {value}")));
    }
    Ok(value)
}

fn parse_ports(env: &HashMap<String, String>, key: &str) -> Result<BTreeSet<u16>, ConfigError> {
    let mut out = BTreeSet::new();
    for item in env.get(key).map(String::as_str).unwrap_or("").split(',') {
        let item = py_strip(item);
        if item.is_empty() {
            continue;
        }
        match item.parse::<u32>() {
            Ok(n) if item.bytes().all(|b| b.is_ascii_digit()) && (1..=65535).contains(&n) => {
                out.insert(n as u16);
            }
            _ => return Err(ConfigError(format!("{key} must be a comma-separated list of ports, got {}", crate::jsonx::py_repr(&item.to_string().into())))),
        }
    }
    Ok(out)
}

fn parse_choice(env: &HashMap<String, String>, key: &str, default: &str, choices: &[&str]) -> Result<String, ConfigError> {
    let raw = env.get(key).filter(|v| !v.is_empty()).map(String::as_str).unwrap_or(default);
    let value = py_strip(raw).to_lowercase();
    if !choices.contains(&value.as_str()) {
        return Err(ConfigError(format!("{key} must be one of {}, got {}", choices.join(", "), crate::jsonx::py_repr(&value.into()))));
    }
    Ok(value)
}

/// All tunables. Construct directly in tests; use [`Settings::from_env`] otherwise.
#[derive(Clone)]
pub struct Settings {
    pub host: String,
    pub port: u16,
    /// Bearer token for the OpenAI-compatible proxy and the ledger/approval API.
    pub api_token: String,
    /// Separate Bearer token for the read-only MCP endpoint. No fallback to `api_token`.
    pub mcp_token: String,
    /// `Origin` values an MCP request may carry (browsers send one, CLIs do not).
    pub allowed_origins: Vec<String>,
    pub upstream_base_url: String,
    pub upstream_api_key: String,
    pub upstream_timeout_s: f64,
    pub ledger_path: String,
    /// Keep the (secret-redacted) request and delivered response so an event can be replayed.
    pub ledger_store_bodies: bool,
    pub ledger_retention_days: u32,
    pub max_body_bytes: usize,
    pub max_untrusted_chars: usize,
    /// What to do when *untrusted* content trips a high-severity rule: block | degrade | flag.
    pub on_untrusted_injection: String,
    /// Same, for text the user typed (trusted, so the default only records it).
    pub on_user_injection: String,
    pub extra_rules: bool,
    pub approval_ttl_s: u64,
}

impl fmt::Debug for Settings {
    // Never print a token, even by accident.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("upstream_base_url", &self.upstream_base_url)
            .field("ledger_path", &self.ledger_path)
            .field("api_auth_configured", &self.api_auth_configured())
            .field("mcp_auth_configured", &self.mcp_auth_configured())
            .finish_non_exhaustive()
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            host: DEFAULT_HOST.into(),
            port: DEFAULT_PORT,
            api_token: String::new(),
            mcp_token: String::new(),
            allowed_origins: Vec::new(),
            upstream_base_url: String::new(),
            upstream_api_key: String::new(),
            upstream_timeout_s: 120.0,
            ledger_path: "data/ledger.sqlite3".into(),
            ledger_store_bodies: true,
            ledger_retention_days: 90,
            max_body_bytes: 1_048_576,
            max_untrusted_chars: 32_000,
            on_untrusted_injection: "block".into(),
            on_user_injection: "flag".into(),
            extra_rules: true,
            approval_ttl_s: 3600,
        }
    }
}

impl Settings {
    pub fn api_auth_configured(&self) -> bool {
        is_usable_token(&self.api_token)
    }
    pub fn mcp_auth_configured(&self) -> bool {
        is_usable_token(&self.mcp_token)
    }
    pub fn upstream_configured(&self) -> bool {
        !py_strip(&self.upstream_base_url).is_empty()
    }
    pub fn is_loopback(&self) -> bool {
        matches!(self.host.as_str(), "127.0.0.1" | "localhost" | "::1")
    }

    pub fn from_process_env() -> Result<Settings, ConfigError> {
        Settings::from_env(&std::env::vars().collect())
    }

    pub fn from_env(e: &HashMap<String, String>) -> Result<Settings, ConfigError> {
        let get = |k: &str| e.get(k).map(|v| py_strip(v).to_string()).unwrap_or_default();
        let port = parse_int(e, "GUARDRAIL_PORT", DEFAULT_PORT as i64, 1, 65535)? as u16;
        // Ports other services on this machine already use: a clash becomes a start-up error.
        if parse_ports(e, "GUARDRAIL_RESERVED_PORTS")?.contains(&port) {
            return Err(ConfigError(format!("GUARDRAIL_PORT {port} is listed in GUARDRAIL_RESERVED_PORTS; pick a different port")));
        }
        let base_url = get("UPSTREAM_LLM_BASE_URL");
        if !base_url.is_empty() && !(base_url.starts_with("http://") || base_url.starts_with("https://")) {
            return Err(ConfigError("UPSTREAM_LLM_BASE_URL must start with http:// or https://".into()));
        }
        let origins = get("GUARDRAIL_ALLOWED_ORIGINS").split(',').map(py_strip).filter(|o| !o.is_empty()).map(|o| o.trim_end_matches('/').to_string()).collect();
        let host = match e.get("GUARDRAIL_HOST").map(|h| py_strip(h)).filter(|h| !h.is_empty()) {
            Some(h) => h.to_string(),
            None => DEFAULT_HOST.to_string(),
        };
        Ok(Settings {
            host,
            port,
            api_token: get("GUARDRAIL_API_TOKEN"),
            mcp_token: get("GUARDRAIL_MCP_TOKEN"),
            allowed_origins: origins,
            upstream_base_url: base_url.trim_end_matches('/').to_string(),
            upstream_api_key: get("UPSTREAM_LLM_API_KEY"),
            upstream_timeout_s: parse_float(e, "UPSTREAM_LLM_TIMEOUT_S", 120.0, 1.0, 3600.0)?,
            ledger_path: Some(get("GUARDRAIL_LEDGER_PATH")).filter(|p| !p.is_empty()).unwrap_or_else(|| "data/ledger.sqlite3".into()),
            ledger_store_bodies: parse_bool(e, "GUARDRAIL_LEDGER_STORE_BODIES", true)?,
            ledger_retention_days: parse_int(e, "GUARDRAIL_LEDGER_RETENTION_DAYS", 90, 0, 3650)? as u32,
            max_body_bytes: parse_int(e, "GUARDRAIL_MAX_BODY_BYTES", 1_048_576, 1024, 64 * 1024 * 1024)? as usize,
            max_untrusted_chars: parse_int(e, "GUARDRAIL_MAX_UNTRUSTED_CHARS", 32_000, 500, 1_000_000)? as usize,
            on_untrusted_injection: parse_choice(e, "GUARDRAIL_ON_UNTRUSTED_INJECTION", "block", INJECTION_MODES)?,
            on_user_injection: parse_choice(e, "GUARDRAIL_ON_USER_INJECTION", "flag", USER_INJECTION_MODES)?,
            extra_rules: parse_bool(e, "GUARDRAIL_EXTRA_RULES", true)?,
            approval_ttl_s: parse_int(e, "GUARDRAIL_APPROVAL_TTL_S", 3600, 30, 7 * 86400)? as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn token_usability() {
        assert!(is_usable_token(&"a1b2c3d4".repeat(4)));
        for bad in ["", "short", "change-me-change-me-change-me", "your-token-here-0123456789", "password-password-password", "<replace-me-replace-me-x>", "  Token0123456789abcdef  "] {
            assert!(!is_usable_token(bad), "{bad}");
        }
    }

    #[test]
    fn defaults_are_loopback_and_fail_closed() {
        let s = Settings::from_env(&env(&[])).unwrap();
        assert_eq!((s.host.as_str(), s.port), ("127.0.0.1", 8180));
        assert!(s.is_loopback() && !s.api_auth_configured() && !s.mcp_auth_configured() && !s.upstream_configured());
        assert_eq!((s.on_untrusted_injection.as_str(), s.on_user_injection.as_str()), ("block", "flag"));
        assert!(s.extra_rules && s.ledger_store_bodies);
    }

    #[test]
    fn bad_values_abort_start_up() {
        for (k, v) in [
            ("GUARDRAIL_PORT", "0"),
            ("GUARDRAIL_PORT", "http"),
            ("GUARDRAIL_ON_UNTRUSTED_INJECTION", "ignore"),
            ("GUARDRAIL_ON_USER_INJECTION", "maybe"),
            ("GUARDRAIL_EXTRA_RULES", "perhaps"),
            ("UPSTREAM_LLM_BASE_URL", "ftp://x"),
            ("GUARDRAIL_APPROVAL_TTL_S", "5"),
            ("GUARDRAIL_MAX_BODY_BYTES", "10"),
            ("UPSTREAM_LLM_TIMEOUT_S", "0"),
            ("GUARDRAIL_RESERVED_PORTS", "80,abc"),
        ] {
            assert!(Settings::from_env(&env(&[(k, v)])).is_err(), "{k}={v}");
        }
        assert!(Settings::from_env(&env(&[("GUARDRAIL_PORT", "9000"), ("GUARDRAIL_RESERVED_PORTS", "9000,9001")])).is_err());
        assert!(Settings::from_env(&env(&[("GUARDRAIL_ON_USER_INJECTION", "IGNORE")])).is_ok());
    }

    #[test]
    fn values_are_normalised() {
        let s = Settings::from_env(&env(&[
            ("UPSTREAM_LLM_BASE_URL", " http://127.0.0.1:11434/v1/ "),
            ("GUARDRAIL_ALLOWED_ORIGINS", "http://a.example/, ,http://b.example"),
            ("GUARDRAIL_LEDGER_STORE_BODIES", "No"),
        ]))
        .unwrap();
        assert_eq!(s.upstream_base_url, "http://127.0.0.1:11434/v1");
        assert_eq!(s.allowed_origins, vec!["http://a.example", "http://b.example"]);
        assert!(!s.ledger_store_bodies);
    }

    #[test]
    fn dotenv_never_overrides_and_handles_quotes_and_comments() {
        let dir = std::env::temp_dir().join(format!("ng-dotenv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".env");
        std::fs::write(&file, "# c\nA=1\nexport B=\"two words\"\nC='x'\nD=val # trailing\nE=\nKEEP=new\nno_equals\n").unwrap();
        let mut target = env(&[("KEEP", "old")]);
        assert_eq!(load_dotenv_into(&file, &mut target), 5);
        assert_eq!(target["A"], "1");
        assert_eq!(target["B"], "two words");
        assert_eq!(target["C"], "x");
        assert_eq!(target["D"], "val");
        assert_eq!(target["KEEP"], "old");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(load_dotenv_into(&dir.join("missing"), &mut target), 0);
    }
}
