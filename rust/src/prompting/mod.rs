//! Prompt-injection containment: nonce fences, a rule-based detector, a sanitiser.
//!
//! Ported from upstream AiSOC `services/agents/app/prompting` (AGPL-3.0) via the Python
//! `home_guardrail.prompting` package. See NOTICE.

pub mod envelope;
pub mod html_entities;
pub mod pyre;
pub mod sanitizer;
pub mod tool_results;
