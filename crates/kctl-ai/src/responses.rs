//! Native OpenAI Responses API (POST /v1/responses) wire mapping and SSE
//! accumulation.
//!
//! Compared with chat completions, the Responses API preserves reasoning-model
//! quality across tool turns, supports strict constrained tool schemas, and
//! routes requests with prompt_cache_key for prompt-cache affinity. kctl speaks
//! it statelessly (store=false): our own Message history is mapped to input
//! items on every turn.

use serde_json::{Value, json};

use crate::error::AiError;
use crate::schema::{cache_key, strictify};
use crate::types::{ChatResponse, Message, Role, ToolCall, ToolDef, Usage, parse_tool_arguments};

/// Build a Responses API request body from kctl chat history.
pub fn request_body(
    model: &str,
    messages: &[Message],
    tools: &[ToolDef],
    stream: bool,
    reasoning_effort: Option<&str>,
    max_output_tokens: u64,
) -> Value {
    let instructions: Vec<&str> = messages
        .iter()
        .filter(|m| m.role == Role::System)
        .map(|m| m.content.as_str())
        .collect();
    let mut input: Vec<Value> = Vec::new();
    for m in messages {
        match m.role {
            Role::System => {}
            Role::User => input.push(json!({
                "type": "message",
                "role": "user",
                "content": [{ "type": "input_text", "text": m.content }],
            })),
            Role::Assistant => {
                if !m.content.is_empty() {
                    input.push(json!({
                        "type": "message",
                        "role": "assistant",
                        "content": [{ "type": "output_text", "text": m.content }],
                    }));
                }
                for tc in &m.tool_calls {
                    input.push(json!({
                        "type": "function_call",
                        "call_id": tc.id,
                        "name": tc.name,
                        "arguments": tc.raw_arguments.clone()
                            .unwrap_or_else(|| tc.arguments.to_string()),
                    }));
                }
            }
            Role::Tool => input.push(json!({
                "type": "function_call_output",
                "call_id": m.tool_call_id.clone().unwrap_or_default(),
                "output": m.content,
            })),
        }
    }
    let mut body = json!({
        "model": model,
        "input": input,
        "stream": stream,
        "store": false,
        "max_output_tokens": max_output_tokens.max(1),
        "prompt_cache_key": cache_key(model, messages),
    });
    if !instructions.is_empty() {
        body["instructions"] = json!(instructions.join("\n\n"));
    }
    if let Some(effort) = reasoning_effort {
        body["reasoning"] = json!({ "effort": effort });
    }
    if !tools.is_empty() {
        body["tools"] = Value::Array(
            tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "name": t.name,
                        "description": t.description,
                        "parameters": strictify(&t.parameters),
                        "strict": true,
                    })
                })
                .collect(),
        );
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
    let total = obj
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| input.saturating_add(output));
    let cached = obj
        .get("input_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if input == 0 && output == 0 && total == 0 {
        None
    } else {
        Some(Usage {
            prompt_tokens: input,
            completion_tokens: output,
            total_tokens: total,
            cached_tokens: cached,
            cache_write_tokens: 0,
        })
    }
}

fn tool_call_from(item: &Value, idx: usize) -> ToolCall {
    let id = item["call_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| item["id"].as_str().filter(|s| !s.is_empty()))
        .map(str::to_string)
        .unwrap_or_else(|| format!("call_{idx}"));
    let name = item["name"].as_str().unwrap_or("").to_string();
    let (arguments, raw_arguments) = match &item["arguments"] {
        Value::String(s) => parse_tool_arguments(s),
        Value::Object(_) => (item["arguments"].clone(), None),
        _ => (json!({}), None),
    };
    ToolCall {
        id,
        name,
        arguments,
        raw_arguments,
        extra_content: None,
    }
}

fn collect_output(output: &Value, content: &mut String, tool_calls: &mut Vec<ToolCall>) {
    let Some(arr) = output.as_array() else {
        return;
    };
    for item in arr {
        match item["type"].as_str().unwrap_or("") {
            "message" => {
                if let Some(parts) = item["content"].as_array() {
                    for part in parts {
                        if part["type"].as_str() == Some("output_text")
                            && let Some(text) = part["text"].as_str()
                        {
                            content.push_str(text);
                        }
                    }
                }
            }
            "function_call" => tool_calls.push(tool_call_from(item, tool_calls.len())),
            _ => {}
        }
    }
}

/// Parse a non-streaming Responses API JSON payload.
pub fn parse_response(v: &Value) -> Result<ChatResponse, AiError> {
    if v["type"].as_str() == Some("error") || v.get("error").is_some_and(|e| !e.is_null()) {
        let msg = v["error"]["message"]
            .as_str()
            .or_else(|| v["message"].as_str())
            .unwrap_or("responses API error");
        return Err(AiError::Parse(msg.to_string()));
    }
    let mut content = String::new();
    let mut tool_calls = Vec::new();
    collect_output(&v["output"], &mut content, &mut tool_calls);
    let status = v["status"].as_str().unwrap_or("completed");
    if status == "failed" {
        let msg = v["error"]["message"]
            .as_str()
            .unwrap_or("response generation failed");
        return Err(AiError::Parse(msg.to_string()));
    }
    let finish_reason = if status == "incomplete" {
        "length"
    } else if !tool_calls.is_empty() {
        "tool_calls"
    } else {
        "stop"
    };
    Ok(ChatResponse {
        content,
        tool_calls,
        finish_reason: Some(finish_reason.to_string()),
        usage: usage_from(&v["usage"]),
        reasoning: None,
    })
}

#[derive(Debug, Default)]
struct Slot {
    item_id: String,
    call_id: String,
    name: String,
    args: String,
}

/// Reassembles Responses API SSE events into a unified ChatResponse.
///
/// Handles response.output_item.added/done (function_call slots),
/// response.output_text.delta, response.function_call_arguments.delta/done,
/// and terminal response.completed/incomplete/failed (usage + status).
#[derive(Debug, Default)]
pub struct ResponsesAccumulator {
    content: String,
    slots: Vec<Slot>,
    usage: Option<Usage>,
    incomplete: bool,
    done: bool,
}

impl ResponsesAccumulator {
    /// Create a fresh accumulator for one streaming response.
    pub fn new() -> Self {
        Self::default()
    }

    fn slot_mut(&mut self, item_id: &str) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|s| s.item_id == item_id)
    }

    /// Apply one SSE data JSON event, returning any new assistant text delta.
    pub fn apply(&mut self, data: &Value) -> Result<Option<String>, AiError> {
        match data["type"].as_str().unwrap_or("") {
            "response.output_item.added" => {
                let item = &data["item"];
                if item["type"].as_str() == Some("function_call") {
                    self.slots.push(Slot {
                        item_id: item["id"].as_str().unwrap_or("").to_string(),
                        call_id: item["call_id"].as_str().unwrap_or("").to_string(),
                        name: item["name"].as_str().unwrap_or("").to_string(),
                        args: String::new(),
                    });
                }
                Ok(None)
            }
            "response.output_text.delta" => {
                let delta = data["delta"].as_str().unwrap_or("");
                if delta.is_empty() {
                    return Ok(None);
                }
                self.content.push_str(delta);
                Ok(Some(delta.to_string()))
            }
            "response.function_call_arguments.delta" => {
                if let Some(item_id) = data["item_id"].as_str()
                    && let Some(slot) = self.slot_mut(item_id)
                    && let Some(frag) = data["delta"].as_str()
                {
                    slot.args.push_str(frag);
                }
                Ok(None)
            }
            "response.function_call_arguments.done" => {
                if let Some(item_id) = data["item_id"].as_str()
                    && let Some(slot) = self.slot_mut(item_id)
                    && let Some(args) = data["arguments"].as_str()
                {
                    slot.args = args.to_string();
                }
                Ok(None)
            }
            "response.output_item.done" => {
                let item = &data["item"];
                if item["type"].as_str() == Some("function_call")
                    && let Some(item_id) = item["id"].as_str()
                    && let Some(slot) = self.slot_mut(item_id)
                {
                    if let Some(args) = item["arguments"].as_str()
                        && !args.is_empty()
                    {
                        slot.args = args.to_string();
                    }
                    if slot.call_id.is_empty()
                        && let Some(cid) = item["call_id"].as_str()
                    {
                        slot.call_id = cid.to_string();
                    }
                }
                Ok(None)
            }
            "response.completed" => {
                let resp = &data["response"];
                self.usage = usage_from(&resp["usage"]);
                if self.slots.is_empty() {
                    let mut content = String::new();
                    let mut calls = Vec::new();
                    collect_output(&resp["output"], &mut content, &mut calls);
                    if self.content.is_empty() {
                        self.content = content;
                    }
                    for tc in calls {
                        self.slots.push(Slot {
                            item_id: tc.id.clone(),
                            call_id: tc.id,
                            name: tc.name,
                            args: tc.raw_arguments.unwrap_or_else(|| tc.arguments.to_string()),
                        });
                    }
                }
                self.done = true;
                Ok(None)
            }
            "response.incomplete" => {
                self.incomplete = true;
                if let Some(u) = usage_from(&data["response"]["usage"]) {
                    self.usage = Some(u);
                }
                self.done = true;
                Ok(None)
            }
            "response.failed" => {
                let msg = data["response"]["error"]["message"]
                    .as_str()
                    .unwrap_or("response generation failed");
                Err(AiError::Parse(msg.to_string()))
            }
            "error" => {
                let msg = data["message"]
                    .as_str()
                    .or_else(|| data["error"]["message"].as_str())
                    .unwrap_or("responses stream error");
                Err(AiError::Parse(msg.to_string()))
            }
            _ => Ok(None),
        }
    }

    /// True once a terminal event (response.completed/incomplete) arrived.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Finalize accumulated events into a ChatResponse.
    pub fn finish(self) -> ChatResponse {
        let mut tool_calls = Vec::new();
        for (idx, slot) in self.slots.into_iter().enumerate() {
            if slot.name.is_empty() && slot.args.is_empty() {
                continue;
            }
            let (arguments, raw_arguments) = parse_tool_arguments(&slot.args);
            tool_calls.push(ToolCall {
                id: if slot.call_id.is_empty() {
                    format!("call_{idx}")
                } else {
                    slot.call_id
                },
                name: slot.name,
                arguments,
                raw_arguments,
                extra_content: None,
            });
        }
        let finish_reason = if self.incomplete {
            "length"
        } else if !tool_calls.is_empty() {
            "tool_calls"
        } else {
            "stop"
        };
        ChatResponse {
            content: self.content,
            tool_calls,
            finish_reason: Some(finish_reason.to_string()),
            usage: self.usage,
            reasoning: None,
        }
    }
}

/// Extract a narration text delta from one Responses SSE line (explain streaming).
pub fn narration_delta(line: &str) -> Option<String> {
    let data = line.trim().strip_prefix("data:")?.trim();
    let v: Value = serde_json::from_str(data).ok()?;
    if v["type"].as_str() == Some("response.output_text.delta") {
        v["delta"].as_str().map(str::to_string)
    } else {
        None
    }
}

/// True when a Responses SSE line terminates the narration stream.
pub fn narration_done(line: &str) -> bool {
    let Some(data) = line.trim().strip_prefix("data:") else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<Value>(data.trim()) else {
        return false;
    };
    matches!(
        v["type"].as_str().unwrap_or(""),
        "response.completed" | "response.incomplete" | "response.failed" | "error"
    )
}
