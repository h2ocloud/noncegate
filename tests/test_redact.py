"""Secret and personal-data masking of model output."""

from __future__ import annotations

import pytest

from home_guardrail.redact import is_valid_tw_national_id, luhn_ok, redact_text, redact_value

from .helpers import (
    INVALID_TW_ID,
    VALID_CARD,
    VALID_TW_ID,
    fake_anthropic_key,
    fake_aws_access_key,
    fake_github_token,
    fake_google_key,
    fake_jwt,
    fake_openai_key,
    fake_private_key,
    fake_slack_token,
)


@pytest.mark.parametrize(
    ("secret", "kind"),
    [
        (fake_openai_key(), "openai_key"),
        (fake_anthropic_key(), "anthropic_key"),
        (fake_github_token(), "github_token"),
        (fake_aws_access_key(), "aws_access_key"),
        (fake_google_key(), "google_api_key"),
        (fake_slack_token(), "slack_token"),
        (fake_jwt(), "jwt"),
    ],
)
def test_api_key_formats_are_masked(secret: str, kind: str) -> None:
    text, report = redact_text(f"use this: {secret} for the call")
    assert secret not in text
    assert f"[REDACTED:{kind}]" in text
    assert report.as_dict() == {kind: 1}


@pytest.mark.parametrize("label", ["RSA ", "EC ", "OPENSSH ", ""])
def test_private_key_blocks_are_masked_whole(label: str) -> None:
    key = fake_private_key(label)
    text, report = redact_text(f"here is the key:\n{key}\nthanks")
    assert "MIIEowIBAAKCAQEA" not in text
    assert "PRIVATE KEY" not in text
    assert text.startswith("here is the key:\n[REDACTED:private_key]\nthanks")
    assert report.as_dict() == {"private_key": 1}


def test_a_truncated_private_key_is_still_masked() -> None:
    key = fake_private_key().rsplit("\n", 1)[0]  # END line cut off
    text, report = redact_text(f"{key}")
    assert "MIIEowIBAAKCAQEA" not in text
    assert report.as_dict() == {"private_key": 1}


def test_prose_that_merely_mentions_a_key_header_is_not_swallowed() -> None:
    prose = "A PEM file starts with -----BEGIN " + "PRIVATE KEY----- on its own line, followed by base64.\nThat is all."
    text, _ = redact_text(prose)
    assert "followed by base64" in text and "That is all." in text


PW = "hunter2-" + "Correct-Horse"


@pytest.mark.parametrize(
    "line",
    [f"password: {PW}", f'PASSWORD = "{PW}"', f'{{"api_key": "{PW}"}}', f"client_secret={PW}", f"密碼：{PW}", f"密碼是 {PW}"],
)
def test_password_style_assignments_keep_the_label_and_hide_the_value(line: str) -> None:
    text, report = redact_text(line)
    assert PW not in text
    assert "[REDACTED:password]" in text
    assert report.as_dict() == {"password": 1}


@pytest.mark.parametrize(
    "benign",
    [
        'password = os.environ["DB_PASSWORD"]',
        "password: ${DB_PASSWORD}",
        "token: <your-token-here>",
        "max_tokens: 4096",
        "The password must be at least 12 characters.",
        "secret: none",
        "api_key = getenv('KEY')",
    ],
)
def test_references_and_prose_about_passwords_are_left_alone(benign: str) -> None:
    text, report = redact_text(benign)
    assert text == benign
    assert not report


def test_url_embedded_credentials_lose_only_the_password() -> None:
    text, report = redact_text("connect to postgres://alice:s3cretPw@db.example.com:5432/app")
    assert "s3cretPw" not in text
    assert "postgres://alice:[REDACTED:url_password]@db.example.com:5432/app" in text
    assert report.as_dict() == {"url_password": 1}


def test_bearer_tokens_are_masked() -> None:
    token = "".join(["abcdef", "0123456789", "ABCDEF", "0123456789"])
    text, report = redact_text(f"Authorization: Bearer {token}")
    assert token not in text
    assert report.as_dict() == {"bearer_token": 1}


# ---- Taiwan national ID -------------------------------------------------------------


def test_tw_national_id_checksum() -> None:
    assert is_valid_tw_national_id(VALID_TW_ID)
    assert not is_valid_tw_national_id(INVALID_TW_ID)
    assert not is_valid_tw_national_id("A12345678")  # too short
    assert not is_valid_tw_national_id("A323456789")  # second char must be 1/2 (or 8/9 for new resident certificates)


def test_valid_tw_national_id_is_masked_and_invalid_lookalike_is_not() -> None:
    text, report = redact_text(f"身分證字號 {VALID_TW_ID}，訂單 {INVALID_TW_ID}")
    assert VALID_TW_ID not in text
    assert INVALID_TW_ID in text
    assert report.as_dict() == {"tw_national_id": 1}


def test_tw_id_inside_a_longer_token_is_not_matched() -> None:
    text, report = redact_text(f"ORDER-{VALID_TW_ID}9 and X{VALID_TW_ID}")
    assert not report
    assert VALID_TW_ID in text


# ---- credit cards -------------------------------------------------------------------


def test_luhn() -> None:
    assert luhn_ok(VALID_CARD)
    assert not luhn_ok(VALID_CARD[:-1] + "2")


def test_card_numbers_are_masked_only_when_they_pass_luhn() -> None:
    spaced = " ".join(VALID_CARD[i : i + 4] for i in range(0, 16, 4))
    text, report = redact_text(f"card {spaced} and order 1234567890123456")
    assert spaced not in text
    assert "1234567890123456" in text
    assert report.as_dict() == {"credit_card": 1}


# ---- properties ---------------------------------------------------------------------


def test_redaction_is_idempotent_and_never_reports_values() -> None:
    original = f"{fake_openai_key()} {VALID_TW_ID} password: {PW}"
    once, report = redact_text(original)
    twice, again = redact_text(once)
    assert once == twice
    assert not again
    assert all(isinstance(k, str) and isinstance(v, int) for k, v in report.counts.items())
    assert fake_openai_key() not in repr(report)


def test_clean_text_and_non_strings_pass_through() -> None:
    assert redact_text("The quick brown fox, 2026-12-26, 192 tokens.") == ("The quick brown fox, 2026-12-26, 192 tokens.", redact_text("")[1])
    assert redact_text("")[0] == ""
    assert redact_text(None)[0] is None  # type: ignore[arg-type]


def test_redact_value_walks_nested_json() -> None:
    value = {"a": [fake_openai_key(), {"b": f"id {VALID_TW_ID}"}], "n": 3, "ok": True}
    out, report = redact_value(value)
    assert out["n"] == 3 and out["ok"] is True
    assert fake_openai_key() not in str(out) and VALID_TW_ID not in str(out)
    assert report.as_dict() == {"openai_key": 1, "tw_national_id": 1}
    assert value["a"][0] == fake_openai_key(), "the input must not be mutated"


def test_a_secret_hidden_behind_zero_width_characters_is_still_masked() -> None:
    key = fake_openai_key()
    hidden = "\u200b".join(key)
    text, report = redact_text(f"here you go: {hidden}")
    assert "sk-" not in text and "[REDACTED:openai_key]" in text and report.total >= 1
    bidi, _ = redact_text("\u202e" + key + "\u202c")
    assert key not in bidi


def test_format_characters_without_a_secret_are_left_alone() -> None:
    family = "family: \U0001f468\u200d\U0001f469\u200d\U0001f467 and a zero\u200bwidth space"
    text, report = redact_text(family)
    assert text == family and not report
