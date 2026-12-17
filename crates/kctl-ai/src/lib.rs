//! Provider-agnostic LLM client and agent-ready tool-calling primitives.
//!
//! This crate is domain-pure (no TUI, no stdout/stderr). It speaks the
//! OpenAI-compatible chat-completions protocol over the same reqwest/rustls/ring
//! stack as the rest of kctl, so it works with OpenAI, Gemini's OpenAI-compatible
//! endpoint, Ollama, vLLM, Vertex AI, or any local server.
//!
//! Layers:
//! - provider::Client: chat + streaming chat against an OpenAI-compatible API.
//! - types: Message, ToolDef, ToolCall, ChatResponse — the tool-calling wire
//!   shape. ToolDef::mutating marks write-actions gated behind --apply.
//! - agent::run_agent: a generic tool-calling loop over any ToolExecutor.
//! - tools::GcpTools: read tools + dry-run mutating previews over kctl-gcp.
//!
//! explain narrates deterministic kctl-resources findings. Prompts and tool
//! output are redacted via kctl-core::redact before leaving the process.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod agent;
pub mod anthropic;
pub mod error;
pub mod explain;
pub mod provider;
pub mod responses;
pub mod schema;
pub mod stream;
pub mod tools;
pub mod types;

pub use agent::{
    AgentOptions, AgentProgress, AgentReport, ExecutedAction, ToolExecutor, ToolOutcome,
    estimate_tokens, mask_tool_outputs, run_agent, spotlight_nonce, wrap_untrusted,
};
pub use error::AiError;
pub use provider::{Backend, Client, content_stream, content_stream_with};
pub use tools::{
    AgentContext, GcpTools, SelectedResourceContext, StagedPayload, StagedProposal,
    build_system_prompt, cap_tool_output, gcp_tools,
};
pub use types::{ChatResponse, Message, Role, ToolCall, ToolDef, Usage};
