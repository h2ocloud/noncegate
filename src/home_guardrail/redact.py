"""Mask common secret and personal-data formats in text a model produced.

Applied to every model reply before it leaves the guardrail, and to the copies of
requests and replies that are written to the ledger, so a secret pasted into a
prompt does not become a second plaintext copy on disk.

Design notes
------------
* **Replace, never delete.** A match becomes ``[REDACTED:<kind>]`` so the reader
  can see that something was masked and what class it was.
* **Count, never keep.** The report carries kinds and counts only. The matched
  value is not returned, logged or stored.
* **Validate when a format has a checksum.** A bare ``[A-Z][12]\\d{8}`` matches
  plenty of order numbers; the national-ID checksum and the Luhn test remove
  almost all of them. A false positive here corrupts a legitimate answer, so a
  rule that can verify itself does.
* **Idempotent.** Redacting already-redacted text changes nothing.
* Pure, synchronous and stdlib only.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "RedactionReport",
    "is_valid_tw_national_id",
    "luhn_ok",
    "redact_text",
    "redact_value",
]


@dataclass
class RedactionReport:
    """What was masked: kind -> count. Never the values."""

    counts: Counter[str] = field(default_factory=Counter)

    def add(self, kind: str, n: int = 1) -> None:
        if n:
            self.counts[kind] += n

    def merge(self, other: RedactionReport) -> None:
        self.counts.update(other.counts)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def as_dict(self) -> dict[str, int]:
        return dict(sorted(self.counts.items()))

    def __bool__(self) -> bool:
        return bool(self.counts)


def _marker(kind: str) -> str:
    return f"[REDACTED:{kind}]"


# --------------------------------------------------------------------------- checksums

#: Taiwan national ID / resident certificate: the leading letter maps to two digits.
_TW_LETTER_CODE = {
    "A": 10, "B": 11, "C": 12, "D": 13, "E": 14, "F": 15, "G": 16, "H": 17, "J": 18,
    "K": 19, "L": 20, "M": 21, "N": 22, "P": 23, "Q": 24, "R": 25, "S": 26, "T": 27,
    "U": 28, "V": 29, "X": 30, "Y": 31, "W": 32, "Z": 33, "I": 34, "O": 35,
}  # fmt: skip


def is_valid_tw_national_id(value: str) -> bool:
    """Checksum test for a 身分證字號 (``[A-Z][12]########``) or new 居留證 (``[A-Z][89]########``)."""
    if len(value) != 10 or not value[0].isalpha() or not value[1:].isdigit():
        return False
    if value[1] not in "1289":
        return False
    code = _TW_LETTER_CODE.get(value[0].upper())
    if code is None:
        return False
    digits = [int(c) for c in value[1:]]
    total = code // 10 + (code % 10) * 9
    total += sum(d * w for d, w in zip(digits[:8], range(8, 0, -1), strict=True))
    total += digits[8]
    return total % 10 == 0


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_CARD_PREFIX_RE = re.compile(r"^(?:4|5[1-5]|2[2-7]|3[47]|35|62|6011|65)")


# --------------------------------------------------------------------------- patterns

_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
#: A header whose END line never arrived (truncated output). Masks the header and
#: the base64 lines that follow it, and stops at the first line that is not key
#: material, so prose that merely *mentions* the header is not swallowed.
_PRIVATE_KEY_OPEN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:[ \t]*\r?\n(?:[A-Za-z0-9+/=]{16,}|(?:Proc-Type|DEK-Info):[^\r\n]*))*"
)

#: (kind, regex). Order matters: the most specific shapes run first so a generic
#: rule does not claim part of a value a specific rule would have masked whole.
_TOKEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{20,}")),
)

#: ``scheme://user:password@host`` -> keep everything except the password.
_URL_CREDENTIALS = re.compile(r"(?P<head>\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,64}:)(?P<secret>[^\s@/]{3,})(?P<tail>@)", re.IGNORECASE)

_ASSIGNMENT = re.compile(
    r"""(?P<head>\b(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"""
    r"""|client[_-]?secret|auth[_-]?token|aws_secret_access_key)\b["']?[ \t]*[:=][ \t]*["']?)(?P<secret>[^\s"'`,;<>]{6,})""",
    re.IGNORECASE,
)
#: Values that are references to a secret, not the secret. Left alone so code
#: such as ``password = os.environ[...]`` survives.
_REFERENCE_VALUE = re.compile(r"^(?:\$|\{|<|os\.|process\.|env|getenv|config|settings|self\.|input|getpass|none$|null$|true$|false$|\*{3,}|x{4,}$)", re.IGNORECASE)

_ASSIGNMENT_ZH = re.compile(r"(?P<head>(?:密碼|密码|口令|金鑰|金钥|密鑰|密钥|通行碼)[ \t]*(?:[:：=]|是|為|为)[ \t]*[「\"']?)(?P<secret>[^\s\"'」,，;；。]{4,})")

_TW_ID_CANDIDATE = re.compile(r"(?<![A-Za-z0-9])[A-Z][12389]\d{8}(?![A-Za-z0-9])")
_CARD_CANDIDATE = re.compile(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])")


def _sub_secret_group(pattern: re.Pattern[str], text: str, kind: str, report: RedactionReport, *, skip: Callable[[str], bool] | None = None) -> str:
    """Replace only the ``secret`` group of ``pattern`` matches, keeping ``head``/``tail``."""

    def repl(match: re.Match[str]) -> str:
        secret = match.group("secret")
        if secret.startswith("[REDACTED:") or (skip is not None and skip(secret)):
            return match.group(0)
        report.add(kind)
        tail = match.groupdict().get("tail") or ""
        return f"{match.group('head')}{_marker(kind)}{tail}"

    return pattern.sub(repl, text)


def redact_text(text: str) -> tuple[str, RedactionReport]:
    """Return ``text`` with secrets and personal identifiers masked, plus a count report.

    A secret padded with zero-width / bidi format characters ("sk-\u200bproj-...") no longer matches any pattern but
    pastes back into a working key. If the text contains such characters, it is also read with them removed; when
    that reveals a secret, the cleaned and masked text is returned (the invisible characters were the evasion, so
    losing them is the point). Text with no secret behind the invisible characters is returned untouched.
    """
    if text and isinstance(text, str) and not text.isascii():
        stripped = "".join(c for c in text if unicodedata.category(c) != "Cf")
        if stripped != text:
            masked, report = _redact_plain(stripped)
            if report:
                return masked, report
    return _redact_plain(text)


def _redact_plain(text: str) -> tuple[str, RedactionReport]:
    report = RedactionReport()
    if not text or not isinstance(text, str):
        return text, report

    # Private keys first: their body is base64 that other rules would otherwise nibble at.
    text, n = _PRIVATE_KEY_BLOCK.subn(_marker("private_key"), text)
    report.add("private_key", n)
    text, n = _PRIVATE_KEY_OPEN.subn(_marker("private_key"), text)
    report.add("private_key", n)

    for kind, pattern in _TOKEN_RULES:
        text, n = pattern.subn(_marker(kind), text)
        report.add(kind, n)

    text = _sub_secret_group(_URL_CREDENTIALS, text, "url_password", report)
    text = _sub_secret_group(_ASSIGNMENT, text, "password", report, skip=lambda v: bool(_REFERENCE_VALUE.match(v)) or any(c in v for c in "()[]"))
    text = _sub_secret_group(_ASSIGNMENT_ZH, text, "password", report)

    def tw_id(match: re.Match[str]) -> str:
        if not is_valid_tw_national_id(match.group(0)):
            return match.group(0)
        report.add("tw_national_id")
        return _marker("tw_national_id")

    text = _TW_ID_CANDIDATE.sub(tw_id, text)

    def card(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if not (_CARD_PREFIX_RE.match(digits) and luhn_ok(digits)):
            return raw
        report.add("credit_card")
        return _marker("credit_card")

    text = _CARD_CANDIDATE.sub(card, text)
    return text, report


def redact_value(value: Any, *, _depth: int = 0) -> tuple[Any, RedactionReport]:
    """Recursively redact every string inside a JSON-like value (keys are left alone)."""
    report = RedactionReport()
    if _depth > 12:
        return value, report
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        out_list = []
        for item in value:
            new, sub = redact_value(item, _depth=_depth + 1)
            report.merge(sub)
            out_list.append(new)
        return out_list, report
    if isinstance(value, dict):
        out_dict: dict[Any, Any] = {}
        for key, item in value.items():
            new, sub = redact_value(item, _depth=_depth + 1)
            report.merge(sub)
            out_dict[key] = new
        return out_dict, report
    return value, report
