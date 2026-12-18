//! Native Anthropic Messages API (POST /v1/messages) wire mapping and SSE
//! accumulation.
//!
//! Native (non OpenAI-compat) access unlocks prompt caching via cache_control
//! ephemeral breakpoints on the static tools + system prefix and a rolling
//! breakpoint on recent history (up to 90% input-cost reduction on multi-turn
//! tool loops), extended thinking with signature-preserving replay, and
//! cache_read/cache_creation token accounting.

use serde_json::{Value, json};

use crate::error::AiError;
use crate::types::{ChatResponse, Message, Role, ToolCall, ToolDef, Usage, parse_tool_arguments};

/// Anthropic API version header value.
pub const VERSION: &str = "2023-06-01";

fn thinking_budget(effort: Option<&str>, model: &str) -> Option<u64> {
    if !model.contains("claude") {
        return None;
    }
    match effort? {
        "low" => Some(2048),
        "medium" => Some(8192),
        "high" => Some(16384),
        _ => None,
    }
}

fn cache_marker() -> Value {
    json!({ "type": "ephemeral" })
}

/// Build a Messages API request body from kctl chat history.
///
/// - System messages become the top-level system block array (cache breakpoint
///   on the last block).
/// - Assistant tool calls become tool_use blocks; opaque reasoning state
///   (thinking blocks with signatures) is replayed first, as Anthropic requires.
/// - Consecutive Tool messages are grouped into one user message of
///   tool_result blocks.
/// - A rolling cache breakpoint marks the last block of the second-to-last
///   message so growing history is incrementally cached.
pub fn request_body(
    model: &str,
    messages: &[Message],
    tools: &[ToolDef],
    stream: bool,
    max_output_tokens: u64,
    reasoning_effort: Option<&str>,
) -> Value {
    let mut system: Vec<Value> = Vec::new();
    let mut msgs: Vec<Value> = Vec::new();
    let mut pending_tool_results: Vec<Value> = Vec::new();

    let push_user_blocks = |msgs: &mut Vec<Value>, mut blocks: Vec<Value>| {
        if blocks.is_empty() {
            return;
        }
        if let Some(last) = msgs.last_mut()
            && last.get("role").and_then(Value::as_str) == Some("user")
            && let Some(arr) = last.get_mut("content").and_then(Value::as_array_mut)
        {
            arr.append(&mut blocks);
        } else {
            msgs.push(json!({
                "role": "user",
                "content": blocks,
            }));
        }
    };

    let flush_tools = |pending: &mut Vec<Value>, msgs: &mut Vec<Value>| {
        if !pending.is_empty() {
            push_user_blocks(msgs, std::mem::take(pending));
        }
    };

    for m in messages {
        match m.role {
            Role::System => system.push(json!({ "type": "text", "text": m.content })),
            Role::User => {
                flush_tools(&mut pending_tool_results, &mut msgs);
                push_user_blocks(
                    &mut msgs,
                    vec![json!({ "type": "text", "text": m.content })],
                );
            }
            Role::Assistant => {
                flush_tools(&mut pending_tool_results, &mut msgs);
                let mut blocks: Vec<Value> = Vec::new();
                if let Some(Value::Array(reasoning)) = &m.reasoning {
                    blocks.extend(reasoning.iter().cloned());
                }
                if !m.content.is_empty() {
                    blocks.push(json!({ "type": "text", "text": m.content }));
                }
                for tc in &m.tool_calls {
                    let input = if tc.arguments.is_object() {
                        tc.arguments.clone()
                    } else {
                        json!({})
                    };
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": tc.id,
                        "name": tc.name,
                        "input": input,
                    }));
                }
                if !blocks.is_empty() {
                    msgs.push(json!({ "role": "assistant", "content": blocks }));
                }
            }
            Role::Tool => {
                pending_tool_results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": m.tool_call_id.clone().unwrap_or_default(),
                    "content": m.content,
                }));
            }
        }
    }
    flush_tools(&mut pending_tool_results, &mut msgs);

    if let Some(last) = system.last_mut() {
        last["cache_control"] = cache_marker();
    }
    // Rolling history breakpoint: cache everything up to (not including) the
    // newest message so each turn reuses the previous turn's cached prefix.
    if msgs.len() >= 2 {
        let idx = msgs.len() - 2;
        if let Some(blocks) = msgs[idx]["content"].as_array_mut()
            && let Some(last) = blocks.last_mut()
        {
            last["cache_control"] = cache_marker();
        }
    }

    let budget = thinking_budget(reasoning_effort, model);
    let mut max_tokens = max_output_tokens.max(1);
    if let Some(b) = budget {
        max_tokens = max_tokens.max(b + 4096);
    }

    let mut body = json!({
        "model": model,
        "messages": msgs,
        "max_tokens": max_tokens,
        "stream": stream,
    });
    if !system.is_empty() {
        body["system"] = Value::Array(system);
    }
    if let Some(b) = budget {
        body["thinking"] = json!({ "type": "enabled", "budget_tokens": b });
    }
    if !tools.is_empty() {
        let mut defs: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters,
                })
            })
            .collect();
        if let Some(last) = defs.last_mut() {
            last["cache_control"] = cache_marker();
        }
        body["tools"] = Value::Array(defs);
    }
    body
}

fn usage_from(v: &Value) -> Option<Usage> {
    let obj = v.as_object()?;
    let input = obj.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
    let output = obj
        .get("output_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached = obj
        .get("cache_read_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_write = obj
        .get("cache_creation_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if input == 0 && output == 0 && cached == 0 && cache_write == 0 {
        None
    } else {
        Some(Usage {
            prompt_tokens: input,
            completion_tokens: output,
            total_tokens: input.saturating_add(output),
            cached_tokens: cached,
            cache_write_tokens: cache_write,
        })
    }
}

fn map_stop_reason(reason: Option<&str>, has_tools: bool) -> String {
    match reason {
        Some("tool_use") => "tool_calls".to_string(),
        Some("max_tokens") => "length".to_string(),
        Some("end_turn") | Some("stop_sequence") => "stop".to_string(),
        Some(other) => other.to_string(),
        None => {
            if has_tools {
                "tool_calls".to_string()
            } else {
                "stop".to_string()
            }
        }
    }
}

/// Parse a non-streaming Messages API JSON payload.
pub fn parse_response(v: &Value) -> Result<ChatResponse, AiError> {
    if v["type"].as_str() == Some("error") {
        let msg = v["error"]["message"]
            .as_str()
            .unwrap_or("anthropic API error");
        return Err(AiError::Parse(msg.to_string()));
    }
    let mut content = String::new();
    let mut tool_calls = Vec::new();
    let mut thinking: Vec<Value> = Vec::new();
    if let Some(blocks) = v["content"].as_array() {
        for block in blocks {
            match block["type"].as_str().unwrap_or("") {
                "text" => content.push_str(block["text"].as_str().unwrap_or("")),
                "tool_use" => {
                    let id = block["id"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("call_{}", tool_calls.len()));
                    let name = block["name"].as_str().unwrap_or("").to_string();
                    let arguments = if block["input"].is_object() {
                        block["input"].clone()
                    } else {
                        json!({})
                    };
                    tool_calls.push(ToolCall {
                        id,
                        name,
                        arguments,
                        raw_arguments: None,
                        extra_content: None,
                    });
                }
                "thinking" => thinking.push(block.clone()),
                _ => {}
            }
        }
    }
    let has_tools = !tool_calls.is_empty();
    Ok(ChatResponse {
        content,
        tool_calls,
        finish_reason: Some(map_stop_reason(v["stop_reason"].as_str(), has_tools)),
        usage: usage_from(&v["usage"]),
        reasoning: if thinking.is_empty() {
            None
        } else {
            Some(Value::Array(thinking))
        },
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum BlockKind {
    #[default]
    Text,
    ToolUse,
    Thinking,
}

#[derive(Debug, Default)]
struct Block {
    kind: BlockKind,
    id: String,
    name: String,
    buf: String,
    signature: String,
}

/// Reassembles Messages API SSE events into a unified ChatResponse.
///
/// Handles message_start (input/cache usage), content_block_start/delta/stop
/// (text, tool_use input_json, thinking + signature), message_delta
/// (stop_reason + cumulative output usage), message_stop, and error events.
#[derive(Debug, Default)]
pub struct AnthropicAccumulator {
    blocks: Vec<Block>,
    prompt_tokens: u64,
    completion_tokens: u64,
    cached_tokens: u64,
    cache_write_tokens: u64,
    stop_reason: Option<String>,
    done: bool,
}

impl AnthropicAccumulator {
    /// Create a fresh accumulator for one streaming message.
    pub fn new() -> Self {
        Self::default()
    }

    fn block_mut(&mut self, index: usize) -> &mut Block {
        if self.blocks.len() <= index {
            self.blocks.resize_with(index + 1, Block::default);
        }
        &mut self.blocks[index]
    }

    /// Apply one SSE data JSON event, returning any new assistant text delta.
    pub fn apply(&mut self, data: &Value) -> Result<Option<String>, AiError> {
        match data["type"].as_str().unwrap_or("") {
            "message_start" => {
                let u = &data["message"]["usage"];
                self.prompt_tokens = u["input_tokens"].as_u64().unwrap_or(0);
                self.completion_tokens = u["output_tokens"].as_u64().unwrap_or(0);
                self.cached_tokens = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
                self.cache_write_tokens = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                Ok(None)
            }
            "content_block_start" => {
                let idx = data["index"].as_u64().unwrap_or(0) as usize;
                let cb = &data["content_block"];
                let block = self.block_mut(idx);
                match cb["type"].as_str().unwrap_or("text") {
                    "tool_use" => {
                        block.kind = BlockKind::ToolUse;
                        block.id = cb["id"].as_str().unwrap_or("").to_string();
                        block.name = cb["name"].as_str().unwrap_or("").to_string();
                    }
                    "thinking" => {
                        block.kind = BlockKind::Thinking;
                        block.buf = cb["thinking"].as_str().unwrap_or("").to_string();
                        block.signature = cb["signature"].as_str().unwrap_or("").to_string();
                    }
                    _ => block.kind = BlockKind::Text,
                }
                Ok(None)
            }
            "content_block_delta" => {
                let idx = data["index"].as_u64().unwrap_or(0) as usize;
                let d = &data["delta"];
                match d["type"].as_str().unwrap_or("") {
                    "text_delta" => {
                        let text = d["text"].as_str().unwrap_or("");
                        if text.is_empty() {
                            return Ok(None);
                        }
                        self.block_mut(idx).buf.push_str(text);
                        Ok(Some(text.to_string()))
                    }
                    "input_json_delta" => {
                        if let Some(frag) = d["partial_json"].as_str() {
                            self.block_mut(idx).buf.push_str(frag);
                        }
                        Ok(None)
                    }
                    "thinking_delta" => {
                        if let Some(t) = d["thinking"].as_str() {
                            self.block_mut(idx).buf.push_str(t);
                        }
                        Ok(None)
                    }
                    "signature_delta" => {
                        if let Some(s) = d["signature"].as_str() {
                            self.block_mut(idx).signature = s.to_string();
                        }
                        Ok(None)
                    }
                    _ => Ok(None),
                }
            }
            "message_delta" => {
                if let Some(reason) = data["delta"]["stop_reason"].as_str() {
                    self.stop_reason = Some(reason.to_string());
                }
                if let Some(out) = data["usage"]["output_tokens"].as_u64() {
                    self.completion_tokens = out;
                }
                Ok(None)
            }
            "message_stop" => {
                self.done = true;
                Ok(None)
            }
            "error" => {
                let msg = data["error"]["message"]
                    .as_str()
                    .unwrap_or("anthropic stream error");
                Err(AiError::Parse(msg.to_string()))
            }
            _ => Ok(None),
        }
    }

    /// True once message_stop arrived.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Finalize accumulated events into a ChatResponse.
    pub fn finish(self) -> ChatResponse {
        let mut content = String::new();
        let mut tool_calls = Vec::new();
        let mut thinking: Vec<Value> = Vec::new();
        for block in &self.blocks {
            match block.kind {
                BlockKind::Text => content.push_str(&block.buf),
                BlockKind::ToolUse => {
                    let (arguments, raw_arguments) = parse_tool_arguments(&block.buf);
                    tool_calls.push(ToolCall {
                        id: if block.id.is_empty() {
                            format!("call_{}", tool_calls.len())
                        } else {
                            block.id.clone()
                        },
                        name: block.name.clone(),
                        arguments,
                        raw_arguments,
                        extra_content: None,
                    });
                }
                BlockKind::Thinking => {
                    if !block.buf.is_empty() || !block.signature.is_empty() {
                        thinking.push(json!({
                            "type": "thinking",
                            "thinking": block.buf,
                            "signature": block.signature,
                        }));
                    }
                }
            }
        }
        let usage = if self.prompt_tokens == 0
            && self.completion_tokens == 0
            && self.cached_tokens == 0
            && self.cache_write_tokens == 0
        {
            None
        } else {
            Some(Usage {
                prompt_tokens: self.prompt_tokens,
                completion_tokens: self.completion_tokens,
                total_tokens: self.prompt_tokens.saturating_add(self.completion_tokens),
                cached_tokens: self.cached_tokens,
                cache_write_tokens: self.cache_write_tokens,
            })
        };
        let has_tools = !tool_calls.is_empty();
        ChatResponse {
            content,
            tool_calls,
            finish_reason: Some(map_stop_reason(self.stop_reason.as_deref(), has_tools)),
            usage,
            reasoning: if thinking.is_empty() {
                None
            } else {
                Some(Value::Array(thinking))
            },
        }
    }
}

/// Extract a narration text delta from one Messages SSE line (explain streaming).
pub fn narration_delta(line: &str) -> Option<String> {
    let data = line.trim().strip_prefix("data:")?.trim();
    let v: Value = serde_json::from_str(data).ok()?;
    if v["type"].as_str() == Some("content_block_delta")
        && v["delta"]["type"].as_str() == Some("text_delta")
    {
        v["delta"]["text"].as_str().map(str::to_string)
    } else {
        None
    }
}

/// True when a Messages SSE line terminates the narration stream.
pub fn narration_done(line: &str) -> bool {
    let Some(data) = line.trim().strip_prefix("data:") else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<Value>(data.trim()) else {
        return false;
    };
    matches!(v["type"].as_str().unwrap_or(""), "message_stop" | "error")
}
