//! The upstream, OpenAI-compatible model server (typically a local LLM).
//!
//! The base URL and key come from the environment only. They are never taken from a request, so a
//! client cannot point the guardrail at another host (no SSRF), and the client's own `Authorization`
//! header is never forwarded: the upstream sees the upstream key and nothing else. Redirects are not
//! followed, so the upstream key cannot be sent to a host the upstream redirected to. `*_PROXY`
//! environment variables are ignored for the same reason.

use crate::config::Settings;
use crate::redact::redact_text;
use serde_json::Value;
use std::io::Read;
use std::time::Duration;

const MAX_UPSTREAM_BYTES: u64 = 32 * 1024 * 1024;

/// The upstream failed, was unreachable or answered something unusable.
#[derive(Debug, Clone)]
pub struct UpstreamError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub upstream_status: Option<u16>,
}

impl UpstreamError {
    fn new(status: u16, code: &'static str, message: impl Into<String>, upstream_status: Option<u16>) -> Self {
        UpstreamError { status, code, message: message.into(), upstream_status }
    }
}

#[derive(Clone)]
pub struct Upstream {
    base: String,
    agent: ureq::Agent,
    api_key: String,
}

fn snippet(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let head: String = text.chars().take(300).collect::<String>().replace('\n', " ");
    redact_text(&head).0
}

impl Upstream {
    pub fn new(settings: &Settings) -> Upstream {
        let timeout = Duration::from_secs_f64(settings.upstream_timeout_s);
        let config = ureq::Agent::config_builder()
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .proxy(None)
            .user_agent("local-llm-guardrail")
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_send_request(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(timeout))
            .timeout_recv_body(Some(timeout))
            .build();
        Upstream { base: settings.upstream_base_url.trim_end_matches('/').to_string(), agent: config.into(), api_key: settings.upstream_api_key.clone() }
    }

    /// Blocking; call from `spawn_blocking`.
    fn request(&self, method: &str, path: &str, json_body: Option<&Value>) -> Result<Value, UpstreamError> {
        if self.base.is_empty() {
            return Err(UpstreamError::new(503, "upstream_not_configured", "UPSTREAM_LLM_BASE_URL is not set", None));
        }
        let url = format!("{}{path}", self.base);
        let result = if method == "POST" {
            let mut req = self.agent.post(&url).header("Accept", "application/json").header("Content-Type", "application/json");
            if !self.api_key.is_empty() {
                req = req.header("Authorization", &format!("Bearer {}", self.api_key));
            }
            let body = serde_json::to_vec(json_body.unwrap_or(&Value::Null)).unwrap_or_default();
            req.send(&body[..])
        } else {
            let mut req = self.agent.get(&url).header("Accept", "application/json");
            if !self.api_key.is_empty() {
                req = req.header("Authorization", &format!("Bearer {}", self.api_key));
            }
            req.call()
        };
        let mut resp = result.map_err(map_transport_error)?;
        let status = resp.status().as_u16();
        let mut buf = Vec::new();
        let read = resp.body_mut().as_reader().take(MAX_UPSTREAM_BYTES + 1).read_to_end(&mut buf);
        if let Err(e) = read {
            return Err(if is_timeout(&e) {
                UpstreamError::new(504, "upstream_timeout", "the upstream model did not answer in time", None)
            } else {
                UpstreamError::new(502, "upstream_unreachable", "cannot reach the upstream model server (ReadError)", None)
            });
        }
        if buf.len() as u64 > MAX_UPSTREAM_BYTES {
            return Err(UpstreamError::new(502, "upstream_too_large", "the upstream reply exceeds the size limit", Some(status)));
        }
        if status >= 400 {
            // Client errors (bad model name, context too long) are the caller's to see; server errors are ours.
            let shown = if status < 500 { status } else { 502 };
            return Err(UpstreamError::new(shown, "upstream_error", format!("upstream answered HTTP {status}: {}", snippet(&buf)), Some(status)));
        }
        serde_json::from_slice(&buf).map_err(|_| UpstreamError::new(502, "upstream_invalid_json", "the upstream reply is not valid JSON", Some(status)))
    }

    pub fn chat(&self, payload: &Value) -> Result<Value, UpstreamError> {
        let data = self.request("POST", "/chat/completions", Some(payload))?;
        if !data.is_object() {
            return Err(UpstreamError::new(502, "upstream_invalid_json", "the upstream reply is not a JSON object", None));
        }
        Ok(data)
    }

    pub fn models(&self) -> Result<Value, UpstreamError> {
        self.request("GET", "/models", None)
    }
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) || e.to_string().to_lowercase().contains("timeout") || e.to_string().to_lowercase().contains("timed out")
}

fn map_transport_error(e: ureq::Error) -> UpstreamError {
    let name = match &e {
        ureq::Error::Timeout(_) => return UpstreamError::new(504, "upstream_timeout", "the upstream model did not answer in time", None),
        ureq::Error::Io(io) if is_timeout(io) => return UpstreamError::new(504, "upstream_timeout", "the upstream model did not answer in time", None),
        ureq::Error::ConnectionFailed | ureq::Error::HostNotFound | ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "ConnectError",
        ureq::Error::Io(_) => "ReadError",
        ureq::Error::Protocol(_) | ureq::Error::LargeResponseHeader(..) => "RemoteProtocolError",
        ureq::Error::BadUri(_) | ureq::Error::Http(_) => "UnsupportedProtocol",
        _ => "TransportError",
    };
    UpstreamError::new(502, "upstream_unreachable", format!("cannot reach the upstream model server ({name})"), None)
}
