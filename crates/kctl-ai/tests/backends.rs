//! Native backend integration tests: OpenAI Responses + Anthropic Messages
//! wire mapping, SSE accumulation, prompt caching, strict schemas, thinking
//! replay, and context-overflow classification.

use kctl_ai::provider::{Backend, Client};
use kctl_ai::schema::{cache_key, strictify};
use kctl_ai::types::{Message, ToolDef};
use kctl_core::config::{AiAuthMode, AiConfig};
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn cfg(base: &str, model: &str, backend: Option<&str>) -> AiConfig {
    AiConfig {
        enabled: true,
        base_url: base.into(),
        model: model.into(),
        auth: AiAuthMode::None,
        backend: backend.map(str::to_string),
        ..Default::default()
    }
}

fn tools() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "list_alerts".into(),
        description: "List active alerts".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "project": { "type": "string" },
                "filter": { "type": "string" }
            },
            "required": ["project"]
        }),
        mutating: false,
    }]
}

fn sse(events: &[Value]) -> ResponseTemplate {
    let body: String = events
        .iter()
        .map(|e| {
            format!(
                "data: {e}

"
            )
        })
        .collect::<Vec<_>>()
        .join("");
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/event-stream")
        .set_body_string(body)
}

#[test]
fn backend_resolution_and_autodetect() {
    let mut c = cfg("http://x", "gpt-4o-mini", None);
    assert_eq!(Backend::from_config(&c).unwrap(), Backend::OpenAiChat);
    c.model = "claude-sonnet-4-5".into();
    assert_eq!(Backend::from_config(&c).unwrap(), Backend::Anthropic);
    c.model = "gpt-4o-mini".into();
    c.base_url = "https://api.anthropic.com".into();
    assert_eq!(Backend::from_config(&c).unwrap(), Backend::Anthropic);
    c.backend = Some("responses".into());
    assert_eq!(Backend::from_config(&c).unwrap(), Backend::OpenAiResponses);
    c.backend = Some("bogus".into());
    assert!(Backend::from_config(&c).is_err());
}

#[test]
fn strictify_makes_optional_nullable_and_requires_all() {
    let schema = json!({
        "type": "object",
        "properties": {
            "project": { "type": "string" },
            "filter": { "type": "string" },
            "nested": {
                "type": "object",
                "properties": { "a": { "type": "integer" } },
                "required": []
            }
        },
        "required": ["project"]
    });
    let out = strictify(&schema);
    assert_eq!(out["additionalProperties"], json!(false));
    let required = out["required"].as_array().unwrap();
    assert_eq!(required.len(), 3);
    assert_eq!(out["properties"]["project"]["type"], json!("string"));
    assert_eq!(
        out["properties"]["filter"]["type"],
        json!(["string", "null"])
    );
    assert_eq!(
        out["properties"]["nested"]["additionalProperties"],
        json!(false)
    );
    assert_eq!(
        out["properties"]["nested"]["properties"]["a"]["type"],
        json!(["integer", "null"])
    );
}

#[test]
fn cache_key_is_stable_and_content_free() {
    let msgs = vec![
        Message::system("sys prompt"),
        Message::user("secret question"),
    ];
    let k1 = cache_key("m", &msgs);
    let k2 = cache_key("m", &msgs);
    assert_eq!(k1, k2);
    assert!(k1.starts_with("kctl-"));
    assert!(!k1.contains("secret"));
    let mut other = msgs.clone();
    other[1] = Message::user("different question");
    assert_eq!(cache_key("m", &other), k1); // user content must not affect routing
    assert_ne!(cache_key("m2", &msgs), k1);
}

#[tokio::test]
async fn responses_non_stream_strict_tools_and_cached_usage() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/responses"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "completed",
            "output": [{
                "type": "function_call",
                "call_id": "call_abc",
                "name": "list_alerts",
                "arguments": r#"{"project":"p"}"#
            }],
            "usage": {
                "input_tokens": 100, "output_tokens": 20, "total_tokens": 120,
                "input_tokens_details": { "cached_tokens": 80 }
            }
        })))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri(), "gpt-5-mini", Some("responses"))).unwrap();
    let msgs = vec![Message::system("sys"), Message::user("alerts?")];
    let resp = client.chat(&msgs, &tools()).await.unwrap();
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(resp.tool_calls[0].id, "call_abc");
    assert_eq!(resp.tool_calls[0].arguments["project"], "p");
    assert_eq!(resp.finish_reason.as_deref(), Some("tool_calls"));
    let usage = resp.usage.unwrap();
    assert_eq!(usage.cached_tokens, 80);
    assert_eq!(usage.prompt_tokens, 100);

    let reqs = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["store"], json!(false));
    assert_eq!(body["tools"][0]["strict"], json!(true));
    assert_eq!(
        body["tools"][0]["parameters"]["additionalProperties"],
        json!(false)
    );
    assert_eq!(
        body["tools"][0]["parameters"]["required"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        body["prompt_cache_key"]
            .as_str()
            .unwrap()
            .starts_with("kctl-")
    );
    assert_eq!(body["instructions"], json!("sys"));
    assert_eq!(body["input"][0]["type"], json!("message"));
    assert_eq!(body["max_output_tokens"], json!(8192));
}

#[tokio::test]
async fn responses_stream_assembles_tool_args_and_usage() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/responses"))
        .respond_with(sse(&[
            json!({"type":"response.output_item.added","item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"list_alerts"}}),
            json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":r#"{"project""#}),
            json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":r#":"p"}"#}),
            json!({"type":"response.output_text.delta","delta":"Checking"}),
            json!({"type":"response.output_text.delta","delta":" alerts."}),
            json!({"type":"response.output_item.done","item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"list_alerts","arguments":r#"{"project":"p"}"#}}),
            json!({"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":50,"output_tokens":9,"input_tokens_details":{"cached_tokens":40}}}}),
        ]))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri(), "gpt-5-mini", Some("responses"))).unwrap();
    let mut deltas = String::new();
    let resp = client
        .chat_complete_stream(&[Message::user("alerts?")], &tools(), |d| {
            deltas.push_str(d)
        })
        .await
        .unwrap();
    assert_eq!(deltas, "Checking alerts.");
    assert_eq!(resp.content, "Checking alerts.");
    assert_eq!(resp.tool_calls[0].arguments["project"], "p");
    assert_eq!(resp.tool_calls[0].id, "call_1");
    assert_eq!(resp.usage.unwrap().cached_tokens, 40);
}

#[tokio::test]
async fn responses_incomplete_maps_to_length() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/responses"))
        .respond_with(sse(&[
            json!({"type":"response.output_text.delta","delta":"partial"}),
            json!({"type":"response.incomplete","response":{"incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":10,"output_tokens":8192}}}),
        ]))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri(), "gpt-5-mini", Some("responses"))).unwrap();
    let resp = client
        .chat_complete_stream(&[Message::user("long")], &[], |_| {})
        .await
        .unwrap();
    assert_eq!(resp.finish_reason.as_deref(), Some("length"));
    assert_eq!(resp.content, "partial");
}

#[tokio::test]
async fn anthropic_non_stream_cache_headers_and_thinking() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(header_exists("anthropic-version"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content": [
                { "type": "thinking", "thinking": "considering", "signature": "sig123" },
                { "type": "text", "text": "Checking." },
                { "type": "tool_use", "id": "toolu_1", "name": "list_alerts", "input": { "project": "p" } }
            ],
            "stop_reason": "tool_use",
            "usage": {
                "input_tokens": 50, "output_tokens": 10,
                "cache_read_input_tokens": 40, "cache_creation_input_tokens": 10
            }
        })))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri(), "claude-sonnet-4-5", Some("anthropic"))).unwrap();
    let msgs = vec![Message::system("sys"), Message::user("alerts?")];
    let resp = client.chat(&msgs, &tools()).await.unwrap();
    assert_eq!(resp.content, "Checking.");
    assert_eq!(resp.tool_calls[0].id, "toolu_1");
    assert_eq!(resp.tool_calls[0].arguments["project"], "p");
    assert_eq!(resp.finish_reason.as_deref(), Some("tool_calls"));
    let reasoning = resp.reasoning.unwrap();
    assert_eq!(reasoning[0]["signature"], "sig123");
    let usage = resp.usage.unwrap();
    assert_eq!(usage.cached_tokens, 40);
    assert_eq!(usage.cache_write_tokens, 10);
    assert_eq!(usage.total_tokens, 60);

    let reqs = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
    let tool_defs = body["tools"].as_array().unwrap();
    assert_eq!(
        tool_defs.last().unwrap()["cache_control"]["type"],
        "ephemeral"
    );
    assert_eq!(tool_defs[0]["input_schema"]["type"], "object");
    assert!(body["max_tokens"].as_u64().unwrap() >= 8192);
    assert!(body.get("thinking").is_none());
}

#[tokio::test]
async fn anthropic_replays_thinking_and_groups_tool_results() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content": [{ "type": "text", "text": "done" }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 5, "output_tokens": 1 }
        })))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri(), "claude-sonnet-4-5", Some("anthropic"))).unwrap();
    let assistant = kctl_ai::ToolCall {
        id: "toolu_1".into(),
        name: "list_alerts".into(),
        arguments: json!({"project":"p"}),
        raw_arguments: None,
        extra_content: None,
    };
    let msgs = vec![
        Message::system("sys"),
        Message::user("alerts?"),
        Message::assistant_with_tool_calls("", vec![assistant]).with_reasoning(Some(
            json!([{ "type": "thinking", "thinking": "t", "signature": "s" }]),
        )),
        Message::tool("toolu_1", r#"{"alerts":[]}"#),
        Message::tool("toolu_1", r#"{"alerts":[]}"#),
        Message::user("summarize"),
    ];
    client.chat(&msgs, &tools()).await.unwrap();
    let reqs = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    let wire = body["messages"].as_array().unwrap();
    // assistant: thinking block replayed first, then tool_use
    assert_eq!(wire[1]["role"], "assistant");
    assert_eq!(wire[1]["content"][0]["type"], "thinking");
    assert_eq!(wire[1]["content"][0]["signature"], "s");
    assert_eq!(wire[1]["content"][1]["type"], "tool_use");
    // consecutive tool results + trailing user turn merged into one user message
    assert_eq!(wire[2]["role"], "user");
    assert_eq!(wire[2]["content"].as_array().unwrap().len(), 3);
    assert_eq!(wire[2]["content"][0]["type"], "tool_result");
    assert_eq!(wire[2]["content"][1]["type"], "tool_result");
    assert_eq!(wire[2]["content"][2]["type"], "text");
    // rolling cache breakpoint on second-to-last message's last block
    let penult = &wire[wire.len() - 2];
    let blocks = penult["content"].as_array().unwrap();
    assert_eq!(blocks.last().unwrap()["cache_control"]["type"], "ephemeral");
}

#[tokio::test]
async fn anthropic_stream_text_tools_thinking_and_cache_usage() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(sse(&[
            json!({"type":"message_start","message":{"usage":{"input_tokens":100,"output_tokens":1,"cache_read_input_tokens":90,"cache_creation_input_tokens":10}}}),
            json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking"}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sigX"}}),
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"content_block_start","index":1,"content_block":{"type":"text"}}),
            json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Check"}}),
            json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"ing."}}),
            json!({"type":"content_block_stop","index":1}),
            json!({"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_9","name":"list_alerts"}}),
            json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":r#"{"project":"#}}),
            json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":r#""p"}"#}}),
            json!({"type":"content_block_stop","index":2}),
            json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}),
            json!({"type":"message_stop"}),
        ]))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri(), "claude-sonnet-4-5", Some("anthropic"))).unwrap();
    let mut deltas = String::new();
    let resp = client
        .chat_complete_stream(&[Message::user("hi")], &tools(), |d| deltas.push_str(d))
        .await
        .unwrap();
    assert_eq!(deltas, "Checking.");
    assert_eq!(resp.content, "Checking.");
    assert_eq!(resp.tool_calls[0].id, "toolu_9");
    assert_eq!(resp.tool_calls[0].arguments["project"], "p");
    assert_eq!(resp.finish_reason.as_deref(), Some("tool_calls"));
    assert_eq!(resp.reasoning.unwrap()[0]["signature"], "sigX");
    let usage = resp.usage.unwrap();
    assert_eq!(usage.cached_tokens, 90);
    assert_eq!(usage.cache_write_tokens, 10);
    assert_eq!(usage.completion_tokens, 42);
}

#[tokio::test]
async fn anthropic_reasoning_effort_sets_thinking_budget() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content": [{ "type": "text", "text": "ok" }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 1, "output_tokens": 1 }
        })))
        .mount(&server)
        .await;
    let mut c = cfg(&server.uri(), "claude-sonnet-4-5", Some("anthropic"));
    c.reasoning_effort = Some("medium".into());
    let client = Client::new(&c).unwrap();
    client.chat(&[Message::user("hi")], &[]).await.unwrap();
    let reqs = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["thinking"]["type"], "enabled");
    assert_eq!(body["thinking"]["budget_tokens"], 8192);
    assert!(body["max_tokens"].as_u64().unwrap() >= 8192 + 4096);
}

#[tokio::test]
async fn anthropic_api_key_uses_x_api_key_header() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(header_exists("x-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "content": [{ "type": "text", "text": "ok" }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 1, "output_tokens": 1 }
        })))
        .mount(&server)
        .await;
    // PATH is always present in the environment; use it as a stand-in key so
    // the test never mutates process env (edition 2024 set_var is unsafe).
    let mut c = cfg(&server.uri(), "claude-sonnet-4-5", Some("anthropic"));
    c.auth = AiAuthMode::ApiKey;
    c.api_key_env = "PATH".into();
    let client = Client::new(&c).unwrap();
    assert!(client.has_key());
    client.chat(&[Message::user("hi")], &[]).await.unwrap();
}

#[tokio::test]
async fn context_overflow_error_is_classified() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": { "message": "This model's maximum context length is 131072 tokens. However, your messages resulted in 140000 tokens.", "code": "context_length_exceeded" }
        })))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri(), "gpt-4o-mini", None)).unwrap();
    let err = client.chat(&[Message::user("hi")], &[]).await.unwrap_err();
    assert!(err.is_context_overflow(), "expected overflow, got {err:?}");
}

#[tokio::test]
async fn responses_json_fallback_when_proxy_ignores_stream() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/responses"))
        .and(body_partial_json(json!({ "stream": true })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "completed",
            "output": [{ "type": "message", "content": [{ "type": "output_text", "text": "fallback" }] }],
            "usage": { "input_tokens": 3, "output_tokens": 1 }
        })))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri(), "gpt-5-mini", Some("responses"))).unwrap();
    let mut deltas = String::new();
    let resp = client
        .chat_complete_stream(&[Message::user("hi")], &[], |d| deltas.push_str(d))
        .await
        .unwrap();
    assert_eq!(resp.content, "fallback");
    assert_eq!(deltas, "fallback");
}

#[test]
fn anthropic_request_body_merges_consecutive_user_and_tool_messages() {
    let msgs = vec![
        Message::system("sys"),
        Message::user("[Compacted prior conversation] summary"),
        Message::user("newest question"),
        Message::assistant_with_tool_calls(
            "",
            vec![kctl_ai::ToolCall {
                id: "t1".into(),
                name: "list_run".into(),
                arguments: json!({}),
                raw_arguments: None,
                extra_content: None,
            }],
        ),
        Message::tool("t1", r#"{"ok":true}"#),
        Message::user("follow-up right after tool"),
    ];
    let body = kctl_ai::anthropic::request_body("claude-sonnet-4-5", &msgs, &[], false, 1024, None);
    let arr = body["messages"].as_array().unwrap();
    // Strict alternating user -> assistant -> user (never two consecutive user entries).
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["role"], "user");
    assert_eq!(arr[0]["content"].as_array().unwrap().len(), 2);
    assert_eq!(arr[1]["role"], "assistant");
    assert_eq!(arr[2]["role"], "user");
    let third = arr[2]["content"].as_array().unwrap();
    assert_eq!(third.len(), 2);
    assert_eq!(third[0]["type"], "tool_result");
    assert_eq!(third[1]["type"], "text");
}
