"""Bearer-token authentication, fail-closed.

A request is accepted only when a usable token is configured **and** the request
presents exactly that token. Every other case is a refusal, and the two refusals
are distinguishable so a misconfigured install says so instead of looking like a
wrong password:

* no usable token configured -> 503 ``auth_not_configured``
* header missing or malformed  -> 401 ``missing_token``
* token does not match         -> 401 ``invalid_token``

Comparison is constant-time. Nothing here logs or returns a token.
"""

from __future__ import annotations

import hmac

from .config import is_usable_token

__all__ = ["AuthFailure", "authenticate", "bearer_token"]


class AuthFailure(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def bearer_token(header: str | None) -> str | None:
    """The token in ``Authorization: Bearer <token>``, or ``None``."""
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    value = value.strip()
    return value or None


def authenticate(header: str | None, expected: str, *, realm: str) -> None:
    """Raise :class:`AuthFailure` unless ``header`` carries the configured token."""
    if not is_usable_token(expected):
        raise AuthFailure(503, "auth_not_configured", f"{realm} authentication is not configured on this server; refusing all requests")
    presented = bearer_token(header)
    if presented is None:
        raise AuthFailure(401, "missing_token", "an 'Authorization: Bearer <token>' header is required")
    if not hmac.compare_digest(presented.encode("utf-8"), expected.strip().encode("utf-8")):
        raise AuthFailure(401, "invalid_token", "the bearer token is not valid")
