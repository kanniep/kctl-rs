//! Server-Sent-Events parsing for streaming chat completions.

use serde_json::Value;

/// A parsed SSE line from a streaming chat response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseEvent {
    /// A content delta to append to the narration.
    Content(String),
    /// The terminal data: `[DONE]` sentinel.
    Done,
    /// A line that carries no content delta (role-only delta, comment, blank).
    Other,
}

/// Parse one SSE line (data: {...}) into an event.
///
/// Only `choices[0].delta.content` deltas are surfaced; role-only deltas,
/// keep-alive comments, and blank lines map to Other.
pub fn parse_sse_line(line: &str) -> SseEvent {
    let line = line.trim();
    let Some(data) = line.strip_prefix("data:") else {
        return SseEvent::Other;
    };
    let data = data.trim();
    if data == "[DONE]" {
        return SseEvent::Done;
    }
    let Ok(v) = serde_json::from_str::<Value>(data) else {
        return SseEvent::Other;
    };
    match v["choices"][0]["delta"]["content"].as_str() {
        Some(c) if !c.is_empty() => SseEvent::Content(c.to_string()),
        _ => SseEvent::Other,
    }
}
