//! Provider-agnostic LLM client and agent-ready tool-calling primitives.
//!
//! This crate is domain-pure (no TUI, no stdout/stderr). It speaks the
//! OpenAI-compatible chat-completions protocol over the same reqwest/rustls/ring
//! stack as the rest of kctl, so it works with OpenAI, Gemini's OpenAI-compatible
//! endpoint, Ollama, vLLM, Vertex AI, or any local server.
//!
//! Two layers:
//! - provider::Client: chat + streaming chat against an OpenAI-compatible API.
//! - types: Message, ToolDef, ToolCall, ChatResponse — the shape a future
//!   tool-calling agent needs. ToolDef::mutating marks write-actions that an
//!   agent must gate behind --apply + explicit confirmation.
//!
//! explain is the first concrete application: narrating deterministic
//! kctl-resources findings. Prompts are redacted via kctl-core::redact before
//! leaving the process.

pub mod error;
pub mod explain;
pub mod provider;
pub mod stream;
pub mod types;

pub use error::AiError;
pub use provider::Client;
pub use types::{ChatResponse, Message, Role, ToolCall, ToolDef};
