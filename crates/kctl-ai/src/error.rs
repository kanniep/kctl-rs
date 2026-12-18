//! AI client errors.

/// Errors produced by the LLM client.
#[derive(Debug, thiserror::Error)]
pub enum AiError {
    /// AI narration is disabled in config.
    #[error("AI is disabled (set [defaults.ai] enabled = true)")]
    Disabled,
    /// Invalid AI configuration (e.g. Vertex AI without a project).
    #[error("AI configuration error: {0}")]
    Config(String),
    /// The configured API-key environment variable is unset/empty.
    #[error("no API key in environment variable {0}")]
    MissingKey(String),
    /// Authentication token acquisition failed (e.g. GCP ADC).
    #[error("AI authentication failed: {0}")]
    Auth(String),
    /// Network/transport failure.
    #[error("AI request failed: {0}")]
    Transport(String),
    /// The provider returned a non-success HTTP status.
    #[error("AI provider returned {status}: {body}")]
    Http {
        /// HTTP status code.
        status: u16,
        /// Response body (truncated).
        body: String,
    },
    /// The response could not be parsed.
    #[error("cannot parse AI response: {0}")]
    Parse(String),
    /// The agent loop exceeded its turn budget.
    #[error("agent exceeded turn limit ({0})")]
    TurnLimit(usize),
    /// The prompt exceeded the model's context window (compaction can recover).
    #[error("AI context window exceeded: {0}")]
    ContextOverflow(String),
}

impl AiError {
    /// Convenience constructor for transport errors.
    pub fn transport(msg: impl Into<String>) -> Self {
        Self::Transport(msg.into())
    }

    /// True when the provider rejected the prompt for exceeding its context
    /// window (the agent loop responds by compacting history and retrying).
    pub fn is_context_overflow(&self) -> bool {
        match self {
            Self::ContextOverflow(_) => true,
            Self::Http { status, body } => matches!(status, 400 | 413) && is_overflow_body(body),
            _ => false,
        }
    }
}

/// Recognize provider-specific context-window overflow error bodies
/// (OpenAI, Gemini, Anthropic, Ollama/vLLM proxies).
pub fn is_overflow_body(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    [
        "context_length_exceeded",
        "maximum context length",
        "context window",
        "prompt is too long",
        "input length",
        "too many tokens",
        "exceeds the maximum number of tokens",
        "reduce the length of the messages",
    ]
    .iter()
    .any(|m| lower.contains(m))
}
