//! AI client errors.

/// Errors produced by the LLM client.
#[derive(Debug, thiserror::Error)]
pub enum AiError {
    /// AI narration is disabled in config.
    #[error("AI is disabled (set [defaults.ai] enabled = true)")]
    Disabled,
    /// The configured API-key environment variable is unset/empty.
    #[error("no API key in environment variable {0}")]
    MissingKey(String),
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
}

impl AiError {
    /// Convenience constructor for transport errors.
    pub fn transport(msg: impl Into<String>) -> Self {
        Self::Transport(msg.into())
    }
}
