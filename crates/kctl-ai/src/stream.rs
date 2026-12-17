//! Server-Sent-Events framing, lossless UTF-8 byte-line decoding, and
//! streaming tool-call accumulation across OpenAI, Gemini, Vertex AI, and Ollama.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::types::{ChatResponse, ToolCall, Usage, parse_tool_arguments};

/// Maximum single SSE line buffer (16 MiB) to guard against unbounded malformed streams.
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Incremental byte-to-line buffer that only decodes UTF-8 at `\n` boundaries.
///
/// Multi-byte UTF-8 sequences never contain `0x0A` (`\n`), so splitting on `\n`
/// before UTF-8 decoding prevents `U+FFFD` replacement corruption when TCP
/// chunks split a multi-byte codepoint mid-character.
#[derive(Debug, Default)]
pub struct Utf8LineBuffer {
    raw: Vec<u8>,
}

impl Utf8LineBuffer {
    /// Create an empty line buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a raw byte chunk from the network stream.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.raw.len().saturating_add(bytes.len()) <= MAX_LINE_BYTES {
            self.raw.extend_from_slice(bytes);
        } else {
            let room = MAX_LINE_BYTES.saturating_sub(self.raw.len());
            self.raw.extend_from_slice(&bytes[..room]);
        }
    }

    /// Pop the next complete `\n`-terminated line, if available.
    pub fn next_line(&mut self) -> Option<String> {
        let pos = self.raw.iter().position(|&b| b == b'\n')?;
        let mut line_bytes: Vec<u8> = self.raw.drain(..=pos).collect();
        if line_bytes.last() == Some(&b'\n') {
            line_bytes.pop();
        }
        if line_bytes.last() == Some(&b'\r') {
            line_bytes.pop();
        }
        Some(decode_utf8(line_bytes))
    }

    /// Flush any trailing unterminated bytes at EOF.
    pub fn finish(&mut self) -> Option<String> {
        if self.raw.is_empty() {
            return None;
        }
        let mut line_bytes = std::mem::take(&mut self.raw);
        if line_bytes.last() == Some(&b'\r') {
            line_bytes.pop();
        }
        Some(decode_utf8(line_bytes))
    }
}

fn decode_utf8(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// A parsed SSE line from a text-only streaming chat response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseEvent {
    /// A content delta to append to the narration.
    Content(String),
    /// The terminal data: `[DONE]` sentinel.
    Done,
    /// A line that carries no content delta (role-only delta, comment, blank).
    Other,
}

/// Parse one SSE line (`data: {...}`) into a content-only [`SseEvent`].
pub fn parse_sse_line(line: &str) -> SseEvent {
    match parse_sse_delta(line) {
        SseDelta::Done => SseEvent::Done,
        SseDelta::Chunk(chunk) => match chunk.content {
            Some(c) if !c.is_empty() => SseEvent::Content(c),
            _ => SseEvent::Other,
        },
        SseDelta::Error(_) | SseDelta::Other => SseEvent::Other,
    }
}

/// One incremental tool-call delta inside `choices[0].delta.tool_calls`.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallDelta {
    /// Wire index reported by the provider (defaults to 0 when omitted).
    pub index: usize,
    /// Call ID (typically present on the first delta for a slot).
    pub id: Option<String>,
    /// Function name (typically present on the first delta for a slot).
    pub name: Option<String>,
    /// Partial JSON arguments fragment to concatenate onto the slot buffer.
    pub arguments_fragment: Option<String>,
    /// Optional provider metadata (e.g. Gemini `extra_content.google.thought_signature`).
    pub extra_content: Option<Value>,
}

/// Structured content + tool-call + usage delta extracted from one SSE `data:` frame.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SseChunk {
    /// Assistant text fragment, if non-empty.
    pub content: Option<String>,
    /// Tool-call fragments in this frame.
    pub tool_calls: Vec<ToolCallDelta>,
    /// Finish reason if present on this frame.
    pub finish_reason: Option<String>,
    /// Token usage if present on this frame.
    pub usage: Option<Usage>,
}

/// Full SSE frame classification supporting text, tool calls, usage, and mid-stream errors.
#[derive(Debug, Clone, PartialEq)]
pub enum SseDelta {
    /// Structured delta chunk.
    Chunk(SseChunk),
    /// Mid-stream provider error payload (`data: {"error": ...}`).
    Error(String),
    /// Terminal `data: [DONE]` frame.
    Done,
    /// Comment, keep-alive, blank line, or unparseable frame.
    Other,
}

/// Parse one SSE line into a full [`SseDelta`].
pub fn parse_sse_delta(line: &str) -> SseDelta {
    let line = line.trim();
    let Some(data) = line.strip_prefix("data:") else {
        return SseDelta::Other;
    };
    let data = data.trim();
    if data == "[DONE]" {
        return SseDelta::Done;
    }
    let Ok(v) = serde_json::from_str::<Value>(data) else {
        return SseDelta::Other;
    };
    if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| err.to_string());
        return SseDelta::Error(msg);
    }

    let usage = v.get("usage").and_then(Usage::from_json);
    let choice = &v["choices"][0];
    let finish_reason = choice["finish_reason"].as_str().map(str::to_string);
    let delta = if choice["delta"].is_object() {
        &choice["delta"]
    } else {
        &choice["message"]
    };

    let content = delta["content"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut tool_calls = Vec::new();
    if let Some(arr) = delta["tool_calls"].as_array() {
        for (pos, tc) in arr.iter().enumerate() {
            let index = tc["index"].as_u64().map(|n| n as usize).unwrap_or(pos);
            let id = tc["id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let name = tc["function"]["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let arguments_fragment = match &tc["function"]["arguments"] {
                Value::String(s) if !s.is_empty() => Some(s.clone()),
                Value::Object(_) => Some(tc["function"]["arguments"].to_string()),
                _ => None,
            };
            let extra_content = tc.get("extra_content").filter(|e| !e.is_null()).cloned();
            tool_calls.push(ToolCallDelta {
                index,
                id,
                name,
                arguments_fragment,
                extra_content,
            });
        }
    }

    if content.is_none() && tool_calls.is_empty() && finish_reason.is_none() && usage.is_none() {
        SseDelta::Other
    } else {
        SseDelta::Chunk(SseChunk {
            content,
            tool_calls,
            finish_reason,
            usage,
        })
    }
}

#[derive(Debug, Default)]
struct PendingToolCall {
    id: String,
    name: String,
    args_buf: String,
    extra_content: Option<Value>,
}

/// Reassembles streamed SSE [`SseChunk`]s into a unified [`ChatResponse`].
///
/// Handles:
/// - Standard OpenAI incremental `delta.tool_calls` argument streaming by index.
/// - Ollama parallel tool-call quirk where distinct tool calls reuse `index: 0`.
/// - Gemini 2.5/3 `extra_content.google.thought_signature` preservation.
/// - Missing call IDs (synthesizes deterministic `call_0`, `call_1`, ...).
#[derive(Debug, Default)]
pub struct StreamAccumulator {
    content: String,
    slots: Vec<PendingToolCall>,
    index_map: BTreeMap<usize, usize>,
    finish_reason: Option<String>,
    usage: Option<Usage>,
}

impl StreamAccumulator {
    /// Create a fresh accumulator for one streaming completion.
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one parsed [`SseChunk`], returning any new content delta slice.
    pub fn apply(&mut self, chunk: SseChunk) -> Option<String> {
        let mut emitted = None;
        if let Some(c) = chunk.content
            && !c.is_empty()
        {
            self.content.push_str(&c);
            emitted = Some(c);
        }
        if let Some(fr) = chunk.finish_reason {
            self.finish_reason = Some(fr);
        }
        if let Some(u) = chunk.usage {
            match &mut self.usage {
                Some(existing) => *existing = u,
                None => self.usage = Some(u),
            }
        }
        for tc in chunk.tool_calls {
            let start_new_slot = match self.index_map.get(&tc.index).copied() {
                None => true,
                Some(slot_idx) => {
                    let cur = &self.slots[slot_idx];
                    let conflicting_id = match (&tc.id, cur.id.is_empty()) {
                        (Some(new_id), false) => new_id != &cur.id,
                        _ => false,
                    };
                    let duplicate_index_new_call = tc.id.is_none()
                        && tc.name.is_some()
                        && !cur.name.is_empty()
                        && (!cur.args_buf.is_empty()
                            || tc.name.as_deref() != Some(cur.name.as_str()));
                    conflicting_id || duplicate_index_new_call
                }
            };

            let slot_idx = if start_new_slot {
                let idx = self.slots.len();
                self.slots.push(PendingToolCall::default());
                self.index_map.insert(tc.index, idx);
                idx
            } else {
                self.index_map[&tc.index]
            };

            let slot = &mut self.slots[slot_idx];
            if slot.id.is_empty()
                && let Some(id) = tc.id
            {
                slot.id = id;
            }
            if slot.name.is_empty()
                && let Some(name) = tc.name
            {
                slot.name = name;
            }
            if let Some(frag) = tc.arguments_fragment {
                slot.args_buf.push_str(&frag);
            }
            if let Some(extra) = tc.extra_content {
                slot.extra_content = Some(extra);
            }
        }
        emitted
    }

    /// Finalize accumulated deltas into a [`ChatResponse`].
    pub fn finish(self) -> ChatResponse {
        let mut tool_calls = Vec::with_capacity(self.slots.len());
        for (idx, slot) in self.slots.into_iter().enumerate() {
            if slot.name.is_empty() && slot.args_buf.is_empty() {
                continue;
            }
            let id = if slot.id.is_empty() {
                format!("call_{idx}")
            } else {
                slot.id
            };
            let (arguments, raw_arguments) = parse_tool_arguments(&slot.args_buf);
            tool_calls.push(ToolCall {
                id,
                name: slot.name,
                arguments,
                raw_arguments,
                extra_content: slot.extra_content,
            });
        }
        ChatResponse {
            content: self.content,
            tool_calls,
            finish_reason: self.finish_reason,
            usage: self.usage,
            reasoning: None,
        }
    }
}
