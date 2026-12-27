//! Bearer-token authentication, fail-closed.
//!
//! * no usable token configured -> 503 `auth_not_configured`
//! * header missing or malformed  -> 401 `missing_token`
//! * token does not match         -> 401 `invalid_token`
//!
//! Comparison is constant-time. Nothing here logs or returns a token.

use crate::config::is_usable_token;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailure {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

/// The token in `Authorization: Bearer <token>`, or `None`.
pub fn bearer_token(header: Option<&str>) -> Option<&str> {
    let header = header.filter(|h| !h.is_empty())?;
    let (scheme, value) = header.split_once(' ').unwrap_or((header, ""));
    if scheme.to_lowercase() != "bearer" {
        return None;
    }
    let value = value.trim_matches(crate::jsonx::py_isspace);
    (!value.is_empty()).then_some(value)
}

/// `Err` unless `header` carries the configured token.
pub fn authenticate(header: Option<&str>, expected: &str, realm: &str) -> Result<(), AuthFailure> {
    if !is_usable_token(expected) {
        return Err(AuthFailure {
            status: 503,
            code: "auth_not_configured",
            message: format!("{realm} authentication is not configured on this server; refusing all requests"),
        });
    }
    let Some(presented) = bearer_token(header) else {
        return Err(AuthFailure { status: 401, code: "missing_token", message: "an 'Authorization: Bearer <token>' header is required".into() });
    };
    let expected = expected.trim_matches(crate::jsonx::py_isspace);
    if presented.len() != expected.len() || !bool::from(presented.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(AuthFailure { status: 401, code: "invalid_token", message: "the bearer token is not valid".into() });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "k3y-0123456789abcdef0123456789abcdef";

    #[test]
    fn accepts_only_the_exact_token() {
        assert!(authenticate(Some(&format!("Bearer {TOKEN}")), TOKEN, "API").is_ok());
        assert!(authenticate(Some(&format!("bearer {TOKEN}")), TOKEN, "API").is_ok());
        for h in [format!("Bearer {TOKEN}x"), format!("Bearer {}", &TOKEN[..TOKEN.len() - 1]), TOKEN.to_string(), "Basic dXNlcjpwYXNz".into(), "Bearer".into(), "Bearer  ".into()] {
            let e = authenticate(Some(&h), TOKEN, "API").unwrap_err();
            assert_eq!(e.status, 401, "{h}");
        }
        assert_eq!(authenticate(None, TOKEN, "API").unwrap_err().code, "missing_token");
        assert_eq!(authenticate(Some(&format!("Bearer {}", "w".repeat(32))), TOKEN, "API").unwrap_err().code, "invalid_token");
    }

    #[test]
    fn unusable_expected_token_refuses_everything_with_503() {
        for expected in ["", "short", "change-me-change-me-change-me"] {
            for header in [None, Some(format!("Bearer {expected}")), Some("Bearer ".to_string())] {
                let e = authenticate(header.as_deref(), expected, "MCP").unwrap_err();
                assert_eq!((e.status, e.code), (503, "auth_not_configured"));
            }
        }
    }
}
