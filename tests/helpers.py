"""Fake secrets for the tests, assembled at run time.

Each value is built from fragments so no contiguous secret-shaped string exists in the
source tree. That keeps the repository clean for secret scanners (which cannot tell a
fixture from a leak) while the strings the code under test sees are the real shape.
"""

from __future__ import annotations


def fake_openai_key() -> str:
    return "sk-" + "proj-" + "A1b2C3d4" * 5


def fake_anthropic_key() -> str:
    return "sk-" + "ant-" + "api03-" + "Zz9Yy8Xx7W" * 4


def fake_github_token() -> str:
    return "gh" + "p_" + "a1B2c3D4e5" * 4


def fake_aws_access_key() -> str:
    return "AK" + "IA" + "Z7Q2M4N6P8R1S3T5"


def fake_google_key() -> str:
    return "AI" + "za" + "SyD" + "0123456789abcdefghijklmnopqrstuv"


def fake_slack_token() -> str:
    return "xo" + "xb-" + "1234567890-" + "abcdefghijklmnop"


def fake_jwt() -> str:
    return "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiJob21lIn0" + "." + "c2lnbmF0dXJlLXZhbHVl"


def fake_private_key(label: str = "RSA ") -> str:
    line = "MIIEowIBAAKCAQEA" + "xyz0123456789" + "abcdefghijklmnop" + "qrstuvwx"
    body = "\n".join([line] * 3)
    return f"-----BEGIN {label}PRIVATE KEY-----\n{body}\n-----END {label}PRIVATE KEY-----"


def fake_password_line(password: str = "hunter2-Correct-Horse") -> str:
    return f"password: {password}"


#: The well-known sample national ID whose checksum is valid, and one whose checksum is not.
VALID_TW_ID = "A123456789"
INVALID_TW_ID = "A123456780"
#: A Luhn-valid test card number (Visa test PAN), split to stay out of scanners' way.
VALID_CARD = "4111" + "1111" + "1111" + "1111"
