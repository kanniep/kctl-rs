//! Agent-ready chat types (OpenAI-compatible wire shape, including Gemini/Vertex extensions).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Chat message role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// System instruction.
    System,
    /// End-user input.
    User,
    /// Model output.
    Assistant,
    /// Tool result fed back to the model.
    Tool,
}

/// A single chat message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// Speaker role.
    pub role: Role,
    /// Message text.
    pub content: String,
    /// Set on Tool messages to correlate with a ToolCall id.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tool_call_id: Option<String>,
    /// Set on Assistant messages that request tool invocations.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub tool_calls: Vec<ToolCall>,
    /// Opaque provider reasoning state echoed back verbatim on assistant turns
    /// (e.g. Anthropic `thinking` blocks with their cryptographic signatures).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reasoning: Option<Value>,
}

impl Message {
    /// A system message.
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: Role::System,
            content: content.into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
            reasoning: None,
        }
    }
    /// A user message.
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: content.into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
            reasoning: None,
        }
    }
    /// An assistant message.
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
            reasoning: None,
        }
    }
    /// Attach opaque provider reasoning state (e.g. Anthropic thinking blocks).
    pub fn with_reasoning(mut self, reasoning: Option<Value>) -> Self {
        self.reasoning = reasoning;
        self
    }
    /// An assistant message that requests tool invocations.
    pub fn assistant_with_tool_calls(
        content: impl Into<String>,
        tool_calls: Vec<ToolCall>,
    ) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
            tool_call_id: None,
            tool_calls,
            reasoning: None,
        }
    }
    /// A tool-result message correlated to a prior tool call.
    pub fn tool(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: Role::Tool,
            content: content.into(),
            tool_call_id: Some(tool_call_id.into()),
            tool_calls: Vec::new(),
            reasoning: None,
        }
    }
}

/// A tool the model may invoke.
///
/// `mutating` is a kctl-side safety marker (never sent to the provider):
/// mutating tools only compute a typed dry-run `MutationPlan` and never
/// dispatch cloud writes without explicit user confirmation / `--apply`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    /// Unique tool name.
    pub name: String,
    /// Natural-language description shown to the model.
    pub description: String,
    /// JSON-Schema parameters object.
    pub parameters: Value,
    /// Whether invoking this tool stages/previews a cloud state change.
    #[serde(default)]
    pub mutating: bool,
}

/// A tool invocation requested by the model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    /// Provider-assigned call id (correlate results via Message::tool).
    pub id: String,
    /// Tool name.
    pub name: String,
    /// Parsed JSON arguments.
    pub arguments: Value,
    /// Raw unparsed argument string when the model emitted invalid JSON (enables self-repair).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub raw_arguments: Option<String>,
    /// Provider-specific metadata (e.g. Gemini 2.5/3 `extra_content.google.thought_signature`)
    /// echoed back verbatim on assistant `tool_calls` turns.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub extra_content: Option<Value>,
}

impl ToolCall {
    /// Construct a standard parsed tool call.
    pub fn new(id: impl Into<String>, name: impl Into<String>, arguments: Value) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            arguments,
            raw_arguments: None,
            extra_content: None,
        }
    }
}

/// Parse a raw JSON argument string from a provider response or stream accumulator.
/// Empty strings map to `{}`; malformed JSON preserves `raw` for model self-repair.
pub fn parse_tool_arguments(raw: &str) -> (Value, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (json!({}), None);
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(val) => (val, None),
        Err(_) => (Value::Null, Some(raw.to_string())),
    }
}

/// Token usage reported by the provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Prompt / input tokens.
    pub prompt_tokens: u64,
    /// Completion / output tokens.
    pub completion_tokens: u64,
    /// Total tokens (`prompt + completion` or provider-reported total).
    pub total_tokens: u64,
    /// Prompt tokens served from the provider's prompt cache (OpenAI
    /// `prompt_tokens_details.cached_tokens`, Anthropic `cache_read_input_tokens`).
    #[serde(default)]
    pub cached_tokens: u64,
    /// Prompt tokens written into the provider's prompt cache (Anthropic
    /// `cache_creation_input_tokens`; 0 for providers without write accounting).
    #[serde(default)]
    pub cache_write_tokens: u64,
}

impl Usage {
    /// Accumulate usage across multiple agent turns.
    pub fn add_assign(&mut self, other: Usage) {
        self.prompt_tokens = self.prompt_tokens.saturating_add(other.prompt_tokens);
        self.completion_tokens = self
            .completion_tokens
            .saturating_add(other.completion_tokens);
        self.total_tokens = self.total_tokens.saturating_add(other.total_tokens);
        self.cached_tokens = self.cached_tokens.saturating_add(other.cached_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
    }

    /// True if no non-zero token counts were reported.
    pub fn is_zero(&self) -> bool {
        self.prompt_tokens == 0 && self.completion_tokens == 0 && self.total_tokens == 0
    }

    /// Parse an OpenAI-compatible `usage` JSON object if present.
    pub fn from_json(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        let prompt = obj
            .get("prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let completion = obj
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = obj
            .get("total_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(prompt.saturating_add(completion));
        let cached = obj
            .get("prompt_tokens_details")
            .and_then(|d| d.get("cached_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if prompt == 0 && completion == 0 && total == 0 {
            None
        } else {
            Some(Self {
                prompt_tokens: prompt,
                completion_tokens: completion,
                total_tokens: total,
                cached_tokens: cached,
                cache_write_tokens: 0,
            })
        }
    }
}

/// A completed chat response (from non-streaming or accumulated SSE streaming).
#[derive(Debug, Clone, Default)]
pub struct ChatResponse {
    /// Assistant text (may be empty when the model only calls tools).
    pub content: String,
    /// Tool calls requested by the model.
    pub tool_calls: Vec<ToolCall>,
    /// Provider finish reason (stop / tool_calls / length / ...).
    pub finish_reason: Option<String>,
    /// Optional token usage reported by the provider.
    pub usage: Option<Usage>,
    /// Opaque provider reasoning state to echo on the next assistant turn
    /// (e.g. Anthropic `thinking` blocks with signatures).
    pub reasoning: Option<Value>,
}
