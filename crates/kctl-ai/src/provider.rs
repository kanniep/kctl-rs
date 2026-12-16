//! OpenAI-compatible chat client over reqwest + rustls/ring.

use std::time::Duration;

use futures::StreamExt;
use kctl_core::config::AiConfig;
use serde_json::{Value, json};

use crate::error::AiError;
use crate::stream::{SseEvent, parse_sse_line};
use crate::types::{ChatResponse, Message, ToolCall, ToolDef};

/// A configured LLM endpoint (OpenAI-compatible).
pub struct Client {
    http: reqwest::Client,
    base_url: String,
    model: String,
    api_key: Option<String>,
}

impl Client {
    /// Build a client from config. Reads the API key from the configured env
    /// var (never persisted). Errors if AI is disabled. A missing key is allowed
    /// so local keyless servers (Ollama) work; remote calls will then 401.
    #[allow(deprecated)] // ring provider: no post-quantum KEX, acceptable (matches kctl-gcp)
    pub fn new(cfg: &AiConfig) -> Result<Self, AiError> {
        if !cfg.enabled {
            return Err(AiError::Disabled);
        }
        let api_key = std::env::var(&cfg.api_key_env)
            .ok()
            .filter(|s| !s.trim().is_empty());
        let _ = rustls::crypto::ring::default_provider().install_default();
        let roots: Vec<reqwest::tls::Certificate> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|c| reqwest::tls::Certificate::from_der(c.as_ref()).ok())
            .collect();
        let http = reqwest::Client::builder()
            .user_agent(concat!("kctl-rs/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
            .tls_certs_only(roots)
            .build()
            .map_err(|e| AiError::transport(format!("cannot build HTTP client: {e}")))?;
        Ok(Self {
            http,
            base_url: cfg.base_url.trim_end_matches('/').to_string(),
            model: cfg.model.clone(),
            api_key,
        })
    }

    /// Whether an API key was found (for UI hints).
    pub fn has_key(&self) -> bool {
        self.api_key.is_some()
    }

    /// The configured model name.
    pub fn model(&self) -> &str {
        &self.model
    }

    fn body(&self, messages: &[Message], tools: &[ToolDef], stream: bool) -> Value {
        let mut body =
            json!({ "model": self.model, "messages": messages_json(messages), "stream": stream });
        if !tools.is_empty() {
            let defs: Vec<Value> = tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        }
                    })
                })
                .collect();
            body["tools"] = Value::Array(defs);
        }
        body
    }

    fn post(&self, body: &Value) -> reqwest::RequestBuilder {
        let url = format!("{}/chat/completions", self.base_url);
        let mut req = self.http.post(url).json(body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }
        req
    }

    /// Non-streaming chat completion (used by the CLI and the future agent loop).
    pub async fn chat(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
    ) -> Result<ChatResponse, AiError> {
        let resp = self
            .post(&self.body(messages, tools, false))
            .send()
            .await
            .map_err(|e| AiError::transport(e.to_string()))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| AiError::transport(e.to_string()))?;
        if !status.is_success() {
            return Err(AiError::Http {
                status: status.as_u16(),
                body: truncate(&text),
            });
        }
        parse_chat_response(&text)
    }

    /// Start a streaming chat completion, returning the raw SSE response.
    /// Feed it to content_stream to get content deltas.
    pub async fn chat_stream(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
    ) -> Result<reqwest::Response, AiError> {
        let resp = self
            .post(&self.body(messages, tools, true))
            .send()
            .await
            .map_err(|e| AiError::transport(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(AiError::Http {
                status: status.as_u16(),
                body: truncate(&text),
            });
        }
        Ok(resp)
    }
}

/// Turn a streaming SSE response into a stream of content deltas.
pub fn content_stream(
    resp: reqwest::Response,
) -> impl futures::Stream<Item = Result<String, AiError>> + Unpin {
    let bytes = resp.bytes_stream();
    Box::pin(futures::stream::unfold(
        (bytes, String::new(), false),
        |(mut bytes, mut buf, done)| async move {
            if done {
                return None;
            }
            loop {
                if let Some(pos) = buf.find('\n') {
                    let line: String = buf.drain(..=pos).collect();
                    match parse_sse_line(&line) {
                        SseEvent::Content(c) => return Some((Ok(c), (bytes, buf, done))),
                        SseEvent::Done => return None,
                        SseEvent::Other => continue,
                    }
                }
                match bytes.next().await {
                    Some(Ok(b)) => buf.push_str(&String::from_utf8_lossy(&b)),
                    Some(Err(e)) => {
                        return Some((Err(AiError::transport(e.to_string())), (bytes, buf, true)));
                    }
                    None => {
                        let line = std::mem::take(&mut buf);
                        if let SseEvent::Content(c) = parse_sse_line(&line) {
                            return Some((Ok(c), (bytes, buf, true)));
                        }
                        return None;
                    }
                }
            }
        },
    ))
}

fn parse_chat_response(text: &str) -> Result<ChatResponse, AiError> {
    let v: Value = serde_json::from_str(text).map_err(|e| AiError::Parse(e.to_string()))?;
    let choice = &v["choices"][0];
    let msg = &choice["message"];
    let content = msg["content"].as_str().unwrap_or("").to_string();
    let finish_reason = choice["finish_reason"].as_str().map(str::to_string);
    let mut tool_calls = Vec::new();
    if let Some(arr) = msg["tool_calls"].as_array() {
        for tc in arr {
            let id = tc["id"].as_str().unwrap_or("").to_string();
            let name = tc["function"]["name"].as_str().unwrap_or("").to_string();
            let args = tc["function"]["arguments"].as_str().unwrap_or("{}");
            let arguments = serde_json::from_str(args).unwrap_or(Value::Null);
            tool_calls.push(ToolCall {
                id,
                name,
                arguments,
            });
        }
    }
    Ok(ChatResponse {
        content,
        tool_calls,
        finish_reason,
    })
}

fn truncate(s: &str) -> String {
    s.chars().take(500).collect()
}

/// Serialize messages to the OpenAI wire shape. Assistant tool_calls use
/// {id, type:function, function:{name, arguments-as-json-string}}; tool results
/// carry tool_call_id.
fn messages_json(messages: &[Message]) -> Vec<Value> {
    messages
        .iter()
        .map(|m| {
            let mut v = json!({ "role": m.role, "content": m.content });
            if let Some(id) = &m.tool_call_id {
                v["tool_call_id"] = json!(id);
            }
            if !m.tool_calls.is_empty() {
                v["tool_calls"] = Value::Array(
                    m.tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.arguments.to_string(),
                                }
                            })
                        })
                        .collect(),
                );
            }
            v
        })
        .collect()
}
