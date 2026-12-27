"""Prompt-injection containment: nonce fences, a rule-based detector, a sanitiser.

Ported from upstream AiSOC ``services/agents/app/prompting`` (AGPL-3.0). Stdlib only.
"""

from .envelope import EvidenceEnvelope, GuardSignal, GuardVerdict, PromptInjectionGuard, make_nonce, system_rule

__all__ = [
    "EvidenceEnvelope",
    "GuardSignal",
    "GuardVerdict",
    "PromptInjectionGuard",
    "make_nonce",
    "system_rule",
]
