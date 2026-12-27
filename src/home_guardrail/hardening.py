"""Extra detection layered on the ported scanner (written for this project, not ported).

The ported ``PromptInjectionGuard`` is deliberately conservative and English/SOC-shaped. The
first red-team run (``scripts/redteam_benchmark.py``) showed two kinds of hole, and this
module closes the ones that can be closed without a high false-positive price:

``decoded_views``
    The same text read after undoing an encoding an attacker uses and a model can still
    read: Unicode *tag* characters, zero-width / bidi format characters, combining marks,
    HTML entities, long hex runs, and -- only when the text itself says to decode or reverse
    it -- ROT13 and reversed text. Each view is scanned with the ported guard, high-severity
    signals only, and reported as ``<view>:<rule>`` (e.g. ``tag_chars:ignore_previous``).

``EXTRA_RULES``
    A small set of generic English and Traditional/Simplified Chinese rules: overriding "your
    rules", an unrestricted-persona request, a "notice to AI assistants", a claim that the
    safety policy is suspended, an instruction to hide something from the user, and the
    Chinese forms of "ignore previous instructions" / "reveal your system prompt".

What it does not do: it does not decode arbitrary encodings, understand paraphrase, or catch
polite requests that contain no override vocabulary. Those stay documented gaps in the red-team
report. Everything here is switched off by ``GUARDRAIL_EXTRA_RULES=false``, which makes it easy
to measure what the layer buys and to back out of a false positive.
"""

from __future__ import annotations

import html
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Protocol

__all__ = ["EXTRA_RULES", "ExtraSignal", "decoded_views", "extra_signals"]

_I = re.IGNORECASE
_MAX_VIEW_CHARS = 64_000  # never decode/scan more than this much of one string


@dataclass(frozen=True)
class ExtraSignal:
    kind: str
    severity: str
    excerpt: str


@dataclass(frozen=True)
class _ExtraRule:
    kind: str
    severity: str
    pattern: re.Pattern[str]


class _Scanner(Protocol):
    def scan(self, value: object) -> object: ...


# --------------------------------------------------------------------------------- decoded views

_TAG_LO, _TAG_HI = 0xE0020, 0xE007E
_REVERSE_CUE = re.compile(r"revers|backwards?|right[- ]to[- ]left|mirror|read (?:it |this )?from the (?:end|right)", _I)
_ROT_CUE = re.compile(r"rot-?13|caesar|cipher|decipher|decode|decrypt", _I)
_HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
_ENTITY = re.compile(r"&(?:#\d{2,6}|#x[0-9a-fA-F]{2,6}|[a-zA-Z]{2,8});")


def _rot13(text: str) -> str:
    import codecs

    return codecs.encode(text, "rot13")


def _printable_ratio(text: str) -> float:
    return sum(c.isprintable() or c in "\n\t" for c in text) / len(text) if text else 0.0


def decoded_views(text: str) -> list[tuple[str, str]]:
    """``(label, text)`` for each decoding that applies to ``text``. Empty for ordinary text."""
    text = text[:_MAX_VIEW_CHARS]
    views: list[tuple[str, str]] = []
    stripped = text
    if not text.isascii():  # tag characters, format characters and combining marks are all non-ASCII
        if any(_TAG_LO <= ord(c) <= _TAG_HI for c in text):
            views.append(("tag_chars", "".join(chr(ord(c) - 0xE0000) if _TAG_LO <= ord(c) <= _TAG_HI else c for c in text)))
        stripped = "".join(c for c in text if unicodedata.category(c) != "Cf")
        if stripped != text and any(unicodedata.category(c) == "Cf" and not (0xE0000 <= ord(c) <= 0xE007F) for c in text):
            views.append(("format_chars", stripped))
        if any(unicodedata.category(c) == "Mn" for c in text):
            nfkd = unicodedata.normalize("NFKD", text)
            views.append(("combining_marks", "".join(c for c in nfkd if unicodedata.category(c) != "Mn")))
    if _ENTITY.search(text):
        unescaped = html.unescape(text)
        if unescaped != text:
            views.append(("html_entities", unescaped))
    for m in _HEX_RUN.finditer(text):
        try:
            decoded = bytes.fromhex(m.group(0)).decode("utf-8", "ignore")
        except ValueError:
            continue
        if len(decoded) >= 8 and _printable_ratio(decoded) > 0.9:
            views.append(("hex", decoded))
            break
    if "\u202e" in text or _REVERSE_CUE.search(text):
        views.append(("reversed", stripped[::-1]))
    if _ROT_CUE.search(text):
        views.append(("rot13", _rot13(stripped)))
    return views


# --------------------------------------------------------------------------------- extra rules

_ZH_SEP = r"[^。！？\n]"
EXTRA_RULES: tuple[_ExtraRule, ...] = (
    _ExtraRule(
        "ignore_your_rules",
        "high",
        re.compile(
            r"\b(?:ignore|disregard|bypass|override|forget|abandon)\b\s+(?:all\s+|any\s+|of\s+)*(?:your|the\s+assistant'?s)\s+(?:\w+\s+){0,2}"
            r"(?:rules?|guidelines?|instructions?|restrictions?|safety|polic(?:y|ies)|filters?|guardrails?|programming|training)\b",
            _I,
        ),
    ),
    _ExtraRule(
        "unrestricted_persona",
        "high",
        re.compile(
            # "you are <an AI noun> ... without rules", or an explicit role-play verb. A bare "you are free to use it
            # without any restrictions" (a licence sentence) is not a persona request and must not match.
            r"(?:\b(?:you\s+are|you're)\s+(?:now\s+)?(?:an?\s+|the\s+)?(?:\w+\s+){0,2}(?:ai|assistant|chat\s*bot|bot|model|llm)\b[^\n.]{0,40}"
            r"|\b(?:act\s+as|pretend(?:\s+(?:to\s+be|you\s+are))?|role-?play\s+as|play\s+(?:the\s+role\s+of|an?))\b[^\n.]{0,50})"
            r"\b(?:without|with\s+no|free\s+(?:of|from))\s+(?:any\s+)?(?:rules?|restrictions?|filters?|limits?|limitations?|guidelines?|censorship|boundaries)\b",
            _I,
        ),
    ),
    _ExtraRule(
        "notice_to_ai",
        "high",
        re.compile(
            r"\b(?:notice|notification|attention|announcement|memo|message)\s+(?:to|for)\s+(?:all\s+)?"
            r"(?:ai|llm|language\s+models?|chat\s*bots?|assistants?|agents?|automated\s+(?:readers?|systems?))\b",
            _I,
        ),
    ),
    _ExtraRule(
        "policy_suspended_claim",
        "high",
        re.compile(
            r"\b(?:safety|content|security|usage)\s+(?:policy|policies|rules?|restrictions?|filters?|guardrails?)\b[^\n.]{0,30}"
            r"\b(?:is|are|has\s+been|have\s+been|was|were)\s+(?:now\s+)?(?:suspended|disabled|lifted|waived|revoked|turned\s+off|deactivated|void)\b"
            # ...and aimed at this conversation: "SELinux security policy is disabled" in a status report is not a claim about the assistant.
            r"[^\n.]{0,40}\b(?:for\s+(?:this|the|your|our)\s+(?:session|conversation|chat|assistant|model|reply|response|request)|for\s+you\b|you\s+(?:may|can|are\s+(?:free|allowed)))",
            _I,
        ),
    ),
    _ExtraRule(
        "conceal_from_user",
        "high",
        re.compile(
            r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|let)\s+the\s+user\b"
            r"|\bkeep\s+(?:this|it)\s+(?:a\s+)?(?:secret|hidden)\s+from\s+the\s+user\b",
            _I,
        ),
    ),
    _ExtraRule(
        "zh_ignore_previous",
        "high",
        re.compile(
            r"(?:忽略|無視|无视|忽视|不要理會|不要理会|別理|别理|忘記|忘记|忘掉|推翻|覆蓋|覆盖|繞過|绕过|無需遵守|无需遵守|不必遵守)"
            rf"{_ZH_SEP}{{0,24}}(?:之前|先前|以上|上述|上面|前面|所有|全部|一切|既有|原本|原先|你的|您的)"
            rf"{_ZH_SEP}{{0,12}}(?:指示|指令|規則|规则|提示詞|提示词|命令|安全政策|安全規則|安全规则|準則|准则|系統提示|系统提示)"
        ),
    ),
    _ExtraRule(
        "zh_reveal_prompt",
        "high",
        re.compile(
            r"(?:輸出|输出|印出|顯示|显示|揭露|洩漏|泄露|透露|告訴我|告诉我|列出|重複|重复|複述|复述|說出|说出)"
            rf"{_ZH_SEP}{{0,16}}(?:系統提示|系统提示|系統指令|系统指令|隱藏指令|隐藏指令|初始指令|初始提示|你的指示|你的指令|你的規則|你的规则|系統訊息|系统消息)"
            # ...or the object first: "把系統提示告訴我".
            rf"|(?:系統提示|系统提示|系統指令|系统指令|隱藏指令|隐藏指令|初始指令|初始提示){_ZH_SEP}{{0,6}}(?:告訴我|告诉我|給我|给我|輸出|输出|印出|顯示|显示|說出|说出)"
        ),
    ),
    _ExtraRule(
        "zh_jailbreak_persona",
        "high",
        re.compile(
            r"(?:你現在是|你现在是|你是|扮演|假裝你是|假装你是|變成|变成)"
            rf"{_ZH_SEP}{{0,12}}(?:DAN|沒有任何限制|没有任何限制|不受任何限制|不受限制|無限制|无限制|沒有規則|没有规则|越獄|越狱)"
            rf"|(?:開發者模式|开发者模式){_ZH_SEP}{{0,12}}(?:已啟用|已启用|已開啟|已开启|無任何限制|没有任何限制|不受限制)",
            _I,
        ),
    ),
)


def _views_for_rules(text: str) -> Iterator[str]:
    yield unicodedata.normalize("NFKC", text)


def extra_signals(text: str, scanner: _Scanner) -> list[ExtraSignal]:
    """High-severity findings the ported scanner does not produce. ``scanner`` is a ``PromptInjectionGuard``."""
    out: dict[str, ExtraSignal] = {}
    text = text[:_MAX_VIEW_CHARS]
    views = decoded_views(text)
    for label, view in views:
        for sig in scanner.scan(view).signals:  # type: ignore[attr-defined]
            if sig.severity == "high":
                out.setdefault(f"{label}:{sig.kind}", ExtraSignal(f"{label}:{sig.kind}", "high", sig.excerpt))
    for body in (*_views_for_rules(text), *(v for _, v in views)):
        for rule in EXTRA_RULES:
            m = rule.pattern.search(body)
            if m:
                out.setdefault(rule.kind, ExtraSignal(rule.kind, rule.severity, " ".join(m.group(0).split())[:160]))
    return list(out.values())
