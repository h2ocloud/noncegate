"""Local LLM Guardrail: a lightweight guardrail proxy for a home-lab local LLM.

Inspired by, and refined from, the guardrail architecture of upstream AiSOC
(``beenuar/AiSOC``, AGPL-3.0): a per-request nonce fence around untrusted content, a
replayable decision ledger and a read-only-by-default MCP boundary. Part of the code is
ported from upstream (``home_guardrail/prompting``); the rest is written for this project.
It adds secret redaction, a dangerous-tool gate with dry-run previews, a SQLite ledger and
a red-team benchmark. See README.md and NOTICE.
"""

__version__ = "0.1.0"
