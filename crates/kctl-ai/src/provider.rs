//! Multi-backend LLM client over reqwest + rustls/ring.
//!
//! Backends:
//! - OpenAiChat: OpenAI-compatible /chat/completions (OpenAI, Gemini, Vertex AI
//!   OpenAI endpoint, Ollama, vLLM, LiteLLM, ...).
//! - OpenAiResponses: native OpenAI /responses (strict tool schemas,
//!   prompt_cache_key affinity, reasoning effort).
//! - Anthropic: native /v1/messages (cache_control prompt caching, thinking
//!   signature replay, cache token accounting).
//!
//! All backends share one pooled HTTP/2 client, async CA-bundle loading,
//! GCP ADC auth for Vertex, and transient-status retry with Retry-After.

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use kctl_core::config::{AiAuthMode, AiConfig};
use kctl_gcp::TokenProvider;
use serde_json::{Value, json};

use crate::error::{AiError, is_overflow_body};
use crate::stream::{
    SseDelta, SseEvent, StreamAccumulator, Utf8LineBuffer, parse_sse_delta, parse_sse_line,
};
use crate::types::{ChatResponse, Message, Role, ToolCall, ToolDef, Usage, parse_tool_arguments};
use crate::{anthropic, responses};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const POOL_IDLE_PER_HOST: usize = 8;
const OPENAI_DEFAULT_BASE: &str = "https://api.openai.com/v1";
const ANTHROPIC_DEFAULT_BASE: &str = "https://api.anthropic.com";

/// Wire protocol backend selected for the LLM endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// OpenAI-compatible chat completions (default; widest proxy support).
    OpenAiChat,
    /// Native OpenAI Responses API.
    OpenAiResponses,
    /// Native Anthropic Messages API.
    Anthropic,
}

impl Backend {
    /// Stable lowercase identifier (config value / telemetry attribute).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChat => "openai",
            Self::OpenAiResponses => "responses",
            Self::Anthropic => "anthropic",
        }
    }

    /// Resolve the backend from config: explicit backend wins; otherwise
    /// auto-detect Anthropic from claude-* models or anthropic.com base URLs.
    pub fn from_config(cfg: &AiConfig) -> Result<Self, AiError> {
        let explicit = cfg
            .backend
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match explicit {
            None => {
                let model = cfg.model.trim().to_ascii_lowercase();
                if model.starts_with("claude") || cfg.base_url.contains("anthropic.com") {
                    Ok(Self::Anthropic)
                } else {
                    Ok(Self::OpenAiChat)
                }
            }
            Some(s) => match s.to_ascii_lowercase().as_str() {
                "openai" | "openai-chat" | "chat" | "chat-completions" => Ok(Self::OpenAiChat),
                "responses" | "openai-responses" => Ok(Self::OpenAiResponses),
                "anthropic" | "claude" | "messages" => Ok(Self::Anthropic),
                other => Err(AiError::Config(format!(
                    "unknown ai backend {other:?} (expected openai | responses | anthropic)"
                ))),
            },
        }
    }
}

#[derive(Clone)]
enum AuthStrategy {
    None,
    BearerKey(String),
    GcpAdc {
        tokens: Arc<TokenProvider>,
        quota_project: Option<String>,
    },
}

/// A configured LLM endpoint (OpenAI-compatible, OpenAI Responses, or Anthropic).
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base_url: String,
    model: String,
    reasoning_effort: Option<String>,
    auth: AuthStrategy,
    retry_delays: Vec<Duration>,
    backend: Backend,
    max_output_tokens: u64,
}

impl Client {
    /// Synchronous constructor using bundled Mozilla TLS roots.
    ///
    /// Reads the API key from cfg.api_key_env when auth == ApiKey (Anthropic
    /// auto-detection swaps the stock OPENAI_API_KEY default for
    /// ANTHROPIC_API_KEY). For custom enterprise CA bundles (KCTL_CA_BUNDLE /
    /// SSL_CERT_FILE) or Vertex AI ADC (auth == GcpAdc), prefer Client::build.
    pub fn new(cfg: &AiConfig) -> Result<Self, AiError> {
        if !cfg.enabled {
            return Err(AiError::Disabled);
        }
        kctl_gcp::ensure_crypto_provider();
        let roots = bundled_roots();
        let http = build_http_client(roots, cfg.timeout_secs)?;
        let backend = Backend::from_config(cfg)?;
        let base_url = effective_base_url(
            &cfg.resolve_base_url(None).map_err(AiError::Config)?,
            backend,
        );
        let auth = resolve_sync_auth(cfg, backend);
        Ok(Self {
            http,
            model: effective_model(&cfg.model, &base_url),
            base_url,
            reasoning_effort: normalized_effort(cfg.reasoning_effort.as_deref()),
            auth,
            retry_delays: default_retry_delays(),
            backend,
            max_output_tokens: cfg.max_output_tokens.max(1),
        })
    }

    /// Async constructor supporting KCTL_CA_BUNDLE / SSL_CERT_FILE via tokio::fs
    /// and GCP Application Default Credentials (TokenProvider) for Vertex AI.
    pub async fn build(
        cfg: &AiConfig,
        tokens: Option<Arc<TokenProvider>>,
        fallback_project: Option<&str>,
    ) -> Result<Self, AiError> {
        if !cfg.enabled {
            return Err(AiError::Disabled);
        }
        kctl_gcp::ensure_crypto_provider();
        let mut roots = bundled_roots();
        let ca_bundle = std::env::var("KCTL_CA_BUNDLE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("SSL_CERT_FILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        if let Some(path) = ca_bundle {
            let pem = tokio::fs::read(path.trim())
                .await
                .map_err(|e| AiError::transport(format!("cannot read CA bundle {path}: {e}")))?;
            let extra = reqwest::tls::Certificate::from_pem_bundle(&pem)
                .map_err(|e| AiError::transport(format!("invalid CA bundle {path}: {e}")))?;
            roots.extend(extra);
        }
        let http = build_http_client(roots, cfg.timeout_secs)?;
        let backend = Backend::from_config(cfg)?;
        let base_url = effective_base_url(
            &cfg.resolve_base_url(fallback_project)
                .map_err(AiError::Config)?,
            backend,
        );
        let quota_project = cfg
            .vertex_project
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| fallback_project.map(str::trim).filter(|s| !s.is_empty()))
            .map(str::to_string);
        let auth = match cfg.auth {
            AiAuthMode::None => AuthStrategy::None,
            AiAuthMode::ApiKey => resolve_sync_auth(cfg, backend),
            AiAuthMode::GcpAdc => AuthStrategy::GcpAdc {
                tokens: tokens.unwrap_or_else(|| Arc::new(TokenProvider::new())),
                quota_project,
            },
        };
        Ok(Self {
            http,
            model: effective_model(&cfg.model, &base_url),
            base_url,
            reasoning_effort: normalized_effort(cfg.reasoning_effort.as_deref()),
            auth,
            retry_delays: default_retry_delays(),
            backend,
            max_output_tokens: cfg.max_output_tokens.max(1),
        })
    }

    /// Override retry backoff delays (used by tests for millisecond retries).
    pub fn with_retry_delays(mut self, delays: Vec<Duration>) -> Self {
        self.retry_delays = delays;
        self
    }

    /// Whether credentials are configured (API key or GCP ADC).
    pub fn has_key(&self) -> bool {
        matches!(
            self.auth,
            AuthStrategy::BearerKey(_) | AuthStrategy::GcpAdc { .. }
        )
    }

    /// The configured model name.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The resolved base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The selected wire protocol backend.
    pub fn backend(&self) -> Backend {
        self.backend
    }

    fn chat_url(&self) -> String {
        format!("{}/chat/completions", self.base_url)
    }

    fn body(&self, messages: &[Message], tools: &[ToolDef], stream: bool) -> Value {
        let mut body =
            json!({ "model": self.model, "messages": messages_json(messages), "stream": stream });
        if let Some(effort) = &self.reasoning_effort {
            body["reasoning_effort"] = json!(effort);
        }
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

    fn backend_request(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
        stream: bool,
    ) -> (String, Value, Vec<(&'static str, String)>) {
        match self.backend {
            Backend::OpenAiChat => (
                self.chat_url(),
                self.body(messages, tools, stream),
                Vec::new(),
            ),
            Backend::OpenAiResponses => (
                format!("{}/responses", self.base_url),
                responses::request_body(
                    &self.model,
                    messages,
                    tools,
                    stream,
                    self.reasoning_effort.as_deref(),
                    self.max_output_tokens,
                ),
                Vec::new(),
            ),
            Backend::Anthropic => (
                format!("{}/v1/messages", self.base_url),
                anthropic::request_body(
                    &self.model,
                    messages,
                    tools,
                    stream,
                    self.max_output_tokens,
                    self.reasoning_effort.as_deref(),
                ),
                vec![("anthropic-version", anthropic::VERSION.to_string())],
            ),
        }
    }

    async fn send_with_retry(
        &self,
        url: &str,
        body: &Value,
        extra_headers: &[(&str, String)],
    ) -> Result<reqwest::Response, AiError> {
        let mut force_refresh = false;
        let mut refreshed_401 = false;
        let max_attempts = self.retry_delays.len() + 1;

        for attempt in 0..max_attempts {
            let mut req = self.http.post(url).json(body);
            for (name, value) in extra_headers {
                req = req.header(*name, value);
            }
            match &self.auth {
                AuthStrategy::None => {}
                AuthStrategy::BearerKey(key) => {
                    if self.backend == Backend::Anthropic {
                        req = req.header("x-api-key", key);
                    } else {
                        req = req.bearer_auth(key);
                    }
                }
                AuthStrategy::GcpAdc {
                    tokens,
                    quota_project,
                } => {
                    let tok = tokens
                        .token(force_refresh)
                        .await
                        .map_err(|e| AiError::Auth(e.to_string()))?;
                    force_refresh = false;
                    req = req.bearer_auth(tok);
                    if let Some(qp) = quota_project {
                        req = req.header("x-goog-user-project", qp);
                    }
                }
            }

            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        return Ok(resp);
                    }
                    let code = status.as_u16();
                    if code == 401
                        && !refreshed_401
                        && matches!(self.auth, AuthStrategy::GcpAdc { .. })
                    {
                        refreshed_401 = true;
                        force_refresh = true;
                        continue;
                    }
                    if is_retryable_status(code) && attempt < self.retry_delays.len() {
                        let delay =
                            retry_after_delay(resp.headers()).unwrap_or(self.retry_delays[attempt]);
                        let _ = resp.bytes().await;
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    let text = resp.text().await.unwrap_or_default();
                    if matches!(code, 400 | 413) && is_overflow_body(&text) {
                        return Err(AiError::ContextOverflow(truncate(&text)));
                    }
                    return Err(AiError::Http {
                        status: code,
                        body: truncate(&text),
                    });
                }
                Err(err) => {
                    if (err.is_connect() || err.is_request()) && attempt < self.retry_delays.len() {
                        tokio::time::sleep(self.retry_delays[attempt]).await;
                        continue;
                    }
                    return Err(AiError::transport(err.to_string()));
                }
            }
        }
        Err(AiError::transport("exhausted AI request retries"))
    }

    /// Non-streaming chat completion (backend-dispatched).
    pub async fn chat(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
    ) -> Result<ChatResponse, AiError> {
        let (url, body, headers) = self.backend_request(messages, tools, false);
        let resp = self.send_with_retry(&url, &body, &headers).await?;
        let text = resp
            .text()
            .await
            .map_err(|e| AiError::transport(e.to_string()))?;
        match self.backend {
            Backend::OpenAiChat => parse_chat_response(&text),
            Backend::OpenAiResponses => {
                let v: Value =
                    serde_json::from_str(&text).map_err(|e| AiError::Parse(e.to_string()))?;
                responses::parse_response(&v)
            }
            Backend::Anthropic => {
                let v: Value =
                    serde_json::from_str(&text).map_err(|e| AiError::Parse(e.to_string()))?;
                anthropic::parse_response(&v)
            }
        }
    }

    /// Start a raw streaming completion, returning the HTTP response.
    /// Feed it to content_stream_with(client.backend()) for narration streaming.
    pub async fn chat_stream(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
    ) -> Result<reqwest::Response, AiError> {
        let (url, body, headers) = self.backend_request(messages, tools, true);
        self.send_with_retry(&url, &body, &headers).await
    }

    /// Stream a completion (content deltas + accumulated tool calls + usage),
    /// invoking on_delta for each assistant text fragment as it arrives.
    ///
    /// Transparently falls back to JSON response parsing if an endpoint/proxy
    /// ignores stream=true and returns application/json.
    pub async fn chat_complete_stream(
        &self,
        messages: &[Message],
        tools: &[ToolDef],
        mut on_delta: impl FnMut(&str),
    ) -> Result<ChatResponse, AiError> {
        let (url, body, headers) = self.backend_request(messages, tools, true);
        let resp = self.send_with_retry(&url, &body, &headers).await?;
        let is_json = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/json"));
        if is_json {
            let text = resp
                .text()
                .await
                .map_err(|e| AiError::transport(e.to_string()))?;
            let parsed = match self.backend {
                Backend::OpenAiChat => parse_chat_response(&text)?,
                Backend::OpenAiResponses => {
                    let v: Value =
                        serde_json::from_str(&text).map_err(|e| AiError::Parse(e.to_string()))?;
                    responses::parse_response(&v)?
                }
                Backend::Anthropic => {
                    let v: Value =
                        serde_json::from_str(&text).map_err(|e| AiError::Parse(e.to_string()))?;
                    anthropic::parse_response(&v)?
                }
            };
            if !parsed.content.is_empty() {
                on_delta(&parsed.content);
            }
            return Ok(parsed);
        }

        match self.backend {
            Backend::OpenAiChat => chat_complete_stream_openai(resp, &mut on_delta).await,
            Backend::OpenAiResponses => {
                drive_sse(resp, responses::ResponsesAccumulator::new(), &mut on_delta).await
            }
            Backend::Anthropic => {
                drive_sse(resp, anthropic::AnthropicAccumulator::new(), &mut on_delta).await
            }
        }
    }
}

async fn chat_complete_stream_openai(
    resp: reqwest::Response,
    on_delta: &mut impl FnMut(&str),
) -> Result<ChatResponse, AiError> {
    let mut bytes = resp.bytes_stream();
    let mut line_buf = Utf8LineBuffer::new();
    let mut acc = StreamAccumulator::new();

    while let Some(chunk) = bytes.next().await {
        let b = chunk.map_err(|e| AiError::transport(e.to_string()))?;
        line_buf.push(&b);
        while let Some(line) = line_buf.next_line() {
            match parse_sse_delta(&line) {
                SseDelta::Chunk(c) => {
                    if let Some(text) = acc.apply(c) {
                        on_delta(&text);
                    }
                }
                SseDelta::Error(msg) => {
                    return Err(AiError::Http {
                        status: 500,
                        body: truncate(&msg),
                    });
                }
                SseDelta::Done => return Ok(acc.finish()),
                SseDelta::Other => {}
            }
        }
    }
    if let Some(tail) = line_buf.finish() {
        match parse_sse_delta(&tail) {
            SseDelta::Chunk(c) => {
                if let Some(text) = acc.apply(c) {
                    on_delta(&text);
                }
            }
            SseDelta::Error(msg) => {
                return Err(AiError::Http {
                    status: 500,
                    body: truncate(&msg),
                });
            }
            SseDelta::Done | SseDelta::Other => {}
        }
    }
    Ok(acc.finish())
}

trait SseAccumulator {
    fn apply_data(&mut self, data: &Value) -> Result<Option<String>, AiError>;
    fn is_done(&self) -> bool;
    fn finish(self) -> ChatResponse;
}

impl SseAccumulator for responses::ResponsesAccumulator {
    fn apply_data(&mut self, data: &Value) -> Result<Option<String>, AiError> {
        self.apply(data)
    }
    fn is_done(&self) -> bool {
        self.is_done()
    }
    fn finish(self) -> ChatResponse {
        self.finish()
    }
}

impl SseAccumulator for anthropic::AnthropicAccumulator {
    fn apply_data(&mut self, data: &Value) -> Result<Option<String>, AiError> {
        self.apply(data)
    }
    fn is_done(&self) -> bool {
        self.is_done()
    }
    fn finish(self) -> ChatResponse {
        self.finish()
    }
}

async fn drive_sse<A: SseAccumulator>(
    resp: reqwest::Response,
    mut acc: A,
    on_delta: &mut impl FnMut(&str),
) -> Result<ChatResponse, AiError> {
    let mut bytes = resp.bytes_stream();
    let mut line_buf = Utf8LineBuffer::new();
    while let Some(chunk) = bytes.next().await {
        let b = chunk.map_err(|e| AiError::transport(e.to_string()))?;
        line_buf.push(&b);
        while let Some(line) = line_buf.next_line() {
            let Some(data) = line.trim().strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data == "[DONE]" {
                return Ok(acc.finish());
            }
            if let Ok(v) = serde_json::from_str::<Value>(data) {
                if let Some(delta) = acc.apply_data(&v)? {
                    on_delta(&delta);
                }
                if acc.is_done() {
                    return Ok(acc.finish());
                }
            }
        }
    }
    if let Some(tail) = line_buf.finish()
        && let Some(data) = tail.trim().strip_prefix("data:")
        && let Ok(v) = serde_json::from_str::<Value>(data.trim())
        && let Some(delta) = acc.apply_data(&v)?
    {
        on_delta(&delta);
    }
    Ok(acc.finish())
}

fn bundled_roots() -> Vec<reqwest::tls::Certificate> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|c| reqwest::tls::Certificate::from_der(c.as_ref()).ok())
        .collect()
}

fn build_http_client(
    roots: Vec<reqwest::tls::Certificate>,
    timeout_secs: u64,
) -> Result<reqwest::Client, AiError> {
    reqwest::Client::builder()
        .user_agent(concat!("kctl-rs/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_max_idle_per_host(POOL_IDLE_PER_HOST)
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .tls_certs_only(roots)
        .build()
        .map_err(|e| AiError::transport(format!("cannot build HTTP client: {e}")))
}

fn resolve_sync_auth(cfg: &AiConfig, backend: Backend) -> AuthStrategy {
    match cfg.auth {
        AiAuthMode::None => AuthStrategy::None,
        AiAuthMode::ApiKey => {
            let env_name = if backend == Backend::Anthropic && cfg.api_key_env == "OPENAI_API_KEY" {
                "ANTHROPIC_API_KEY"
            } else {
                cfg.api_key_env.as_str()
            };
            if env_name.trim().is_empty() {
                AuthStrategy::None
            } else {
                match std::env::var(env_name)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                {
                    Some(k) => AuthStrategy::BearerKey(k),
                    None => AuthStrategy::None,
                }
            }
        }
        AiAuthMode::GcpAdc => AuthStrategy::GcpAdc {
            tokens: Arc::new(TokenProvider::new()),
            quota_project: cfg.vertex_project.clone(),
        },
    }
}

fn effective_base_url(base: &str, backend: Backend) -> String {
    if backend == Backend::Anthropic && (base.is_empty() || base == OPENAI_DEFAULT_BASE) {
        ANTHROPIC_DEFAULT_BASE.to_string()
    } else {
        base.to_string()
    }
}

fn normalized_effort(effort: Option<&str>) -> Option<String> {
    effort
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Vertex AI OpenAI-compatible endpoints require publisher-prefixed model names
/// (e.g. google/gemini-2.5-flash). Auto-prefix bare gemini-* models on /endpoints/openapi.
fn effective_model(model: &str, base_url: &str) -> String {
    let trimmed = model.trim();
    if base_url.contains("/endpoints/openapi")
        && !trimmed.contains('/')
        && trimmed.starts_with("gemini-")
    {
        format!("google/{trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn default_retry_delays() -> Vec<Duration> {
    vec![
        Duration::from_millis(250),
        Duration::from_millis(750),
        Duration::from_millis(2000),
    ]
}

fn is_retryable_status(code: u16) -> bool {
    matches!(code, 429 | 502 | 503 | 504 | 529)
}

fn retry_after_delay(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    let secs: u64 = raw.trim().parse().ok()?;
    Some(Duration::from_secs(secs.min(15)))
}

/// Turn a streaming SSE response into a lossless UTF-8 stream of content deltas
/// (OpenAI-compatible chat completions framing).
pub fn content_stream(
    resp: reqwest::Response,
) -> impl futures::Stream<Item = Result<String, AiError>> + Unpin {
    content_stream_with(resp, Backend::OpenAiChat)
}

/// Turn a streaming SSE response into a lossless UTF-8 stream of content deltas
/// using the framing of the given backend (chat completions, Responses, or
/// Anthropic Messages).
pub fn content_stream_with(
    resp: reqwest::Response,
    backend: Backend,
) -> impl futures::Stream<Item = Result<String, AiError>> + Unpin {
    let bytes = resp.bytes_stream();
    Box::pin(futures::stream::unfold(
        (bytes, Utf8LineBuffer::new(), false, backend),
        |(mut bytes, mut buf, done, backend)| async move {
            if done {
                return None;
            }
            loop {
                if let Some(line) = buf.next_line() {
                    match narration_event(backend, &line) {
                        SseEvent::Content(c) => return Some((Ok(c), (bytes, buf, false, backend))),
                        SseEvent::Done => return None,
                        SseEvent::Other => continue,
                    }
                }
                match bytes.next().await {
                    Some(Ok(b)) => buf.push(&b),
                    Some(Err(e)) => {
                        return Some((
                            Err(AiError::transport(e.to_string())),
                            (bytes, buf, true, backend),
                        ));
                    }
                    None => {
                        if let Some(line) = buf.finish()
                            && let SseEvent::Content(c) = narration_event(backend, &line)
                        {
                            return Some((Ok(c), (bytes, buf, true, backend)));
                        }
                        return None;
                    }
                }
            }
        },
    ))
}

fn narration_event(backend: Backend, line: &str) -> SseEvent {
    match backend {
        Backend::OpenAiChat => parse_sse_line(line),
        Backend::OpenAiResponses => {
            if responses::narration_done(line) {
                SseEvent::Done
            } else if let Some(c) = responses::narration_delta(line) {
                SseEvent::Content(c)
            } else {
                SseEvent::Other
            }
        }
        Backend::Anthropic => {
            if anthropic::narration_done(line) {
                SseEvent::Done
            } else if let Some(c) = anthropic::narration_delta(line) {
                SseEvent::Content(c)
            } else {
                SseEvent::Other
            }
        }
    }
}

fn parse_chat_response(text: &str) -> Result<ChatResponse, AiError> {
    let v: Value = serde_json::from_str(text).map_err(|e| AiError::Parse(e.to_string()))?;
    let usage = v.get("usage").and_then(Usage::from_json);
    let choice = &v["choices"][0];
    let msg = &choice["message"];
    let content = msg["content"].as_str().unwrap_or("").to_string();
    let finish_reason = choice["finish_reason"].as_str().map(str::to_string);
    let mut tool_calls = Vec::new();
    if let Some(arr) = msg["tool_calls"].as_array() {
        for (idx, tc) in arr.iter().enumerate() {
            let id = tc["id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("call_{idx}"));
            let name = tc["function"]["name"].as_str().unwrap_or("").to_string();
            let (arguments, raw_arguments) = match &tc["function"]["arguments"] {
                Value::String(s) => parse_tool_arguments(s),
                Value::Object(_) => (tc["function"]["arguments"].clone(), None),
                Value::Null => (json!({}), None),
                other => parse_tool_arguments(&other.to_string()),
            };
            let extra_content = tc.get("extra_content").filter(|e| !e.is_null()).cloned();
            tool_calls.push(ToolCall {
                id,
                name,
                arguments,
                raw_arguments,
                extra_content,
            });
        }
    }
    Ok(ChatResponse {
        content,
        tool_calls,
        finish_reason,
        usage,
        reasoning: None,
    })
}

fn truncate(s: &str) -> String {
    s.chars().take(500).collect()
}

/// Serialize messages to the OpenAI wire shape.
///
/// - Assistant messages with tool calls and empty text send "content": null
///   (required by strict OpenAI/Anthropic/LiteLLM/Mistral proxies).
/// - extra_content (such as Gemini thought_signature) is echoed verbatim.
fn messages_json(messages: &[Message]) -> Vec<Value> {
    messages
        .iter()
        .map(|m| {
            let content_val =
                if m.role == Role::Assistant && m.content.is_empty() && !m.tool_calls.is_empty() {
                    Value::Null
                } else {
                    Value::String(m.content.clone())
                };
            let mut v = json!({ "role": m.role, "content": content_val });
            if let Some(id) = &m.tool_call_id {
                v["tool_call_id"] = json!(id);
            }
            if !m.tool_calls.is_empty() {
                v["tool_calls"] = Value::Array(
                    m.tool_calls
                        .iter()
                        .map(|tc| {
                            let args_str = tc
                                .raw_arguments
                                .clone()
                                .unwrap_or_else(|| tc.arguments.to_string());
                            let mut item = json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": args_str,
                                }
                            });
                            if let Some(extra) = &tc.extra_content {
                                item["extra_content"] = extra.clone();
                            }
                            item
                        })
                        .collect(),
                );
            }
            v
        })
        .collect()
}
