//! NonceGate (Rust): a single static-binary security airlock for local LLMs.
//!
//! A drop-in, feature-parity port of the Python `home_guardrail` package: per-request nonce fencing,
//! prompt-injection detection, secret redaction, a dangerous-tool-call gate with human approvals, a
//! SQLite hash-chain ledger, a read-only MCP endpoint and an embedded report page.

pub mod app;
pub mod auth;
pub mod config;
pub mod guard;
pub mod hardening;
pub mod jsonx;
pub mod ledger;
pub mod logx;
pub mod mcp;
pub mod prompting;
pub mod pyre;
pub mod redact;
pub mod replay;
pub mod shlex;
pub mod sse;
pub mod timeutil;
pub mod toolgate;
pub mod ui;
pub mod upstream;
#[cfg(feature = "telegram")]
pub mod watcher;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
