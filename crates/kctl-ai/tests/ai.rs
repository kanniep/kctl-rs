//! kctl-ai unit + mock-server tests (SSE UTF-8, retries, Vertex ADC, Gemini thought_signature).

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use kctl_ai::explain::ai_prompt;
use kctl_ai::provider::content_stream;
use kctl_ai::stream::{
    SseDelta, SseEvent, StreamAccumulator, Utf8LineBuffer, parse_sse_delta, parse_sse_line,
};
use kctl_ai::{AiError, Client, Message, Role, ToolCall, ToolDef};
use kctl_core::config::{AiAuthMode, AiConfig};
use kctl_gcp::TokenProvider;
use kctl_resources::explain::{Facts, Finding, Severity};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn cfg(base: &str) -> AiConfig {
    AiConfig {
        enabled: true,
        base_url: base.into(),
        model: "test-model".into(),
        api_key_env: "KCTL_AI_TEST_KEY_UNSET".into(),
        timeout_secs: 10,
        ..Default::default()
    }
}

fn finding(title: &str, detail: &str) -> Finding {
    Finding {
        severity: Severity::Warning,
        code: "test-code",
        title: title.into(),
        detail: detail.into(),
        recommendation: "do something".into(),
    }
}

#[test]
fn sse_parsing() {
    assert_eq!(
        parse_sse_line(r#"data: {"choices":[{"delta":{"content":"Hi"}}]}"#),
        SseEvent::Content("Hi".into())
    );
    assert_eq!(parse_sse_line("data: [DONE]"), SseEvent::Done);
    assert_eq!(
        parse_sse_line(r#"data: {"choices":[{"delta":{"role":"assistant"}}]}"#),
        SseEvent::Other
    );
    assert_eq!(parse_sse_line(": keep-alive"), SseEvent::Other);
    assert_eq!(parse_sse_line(""), SseEvent::Other);
    assert_eq!(parse_sse_line("data: not-json"), SseEvent::Other);
}

#[test]
fn utf8_line_buffer_preserves_multibyte_chars_across_byte_splits() {
    let line = "data: {\"choices\":[{\"delta\":{\"content\":\"Latency — 42ms → 🚀 ok\"}}]}\r\n";
    let mut buf = Utf8LineBuffer::new();
    for b in line.as_bytes() {
        buf.push(std::slice::from_ref(b));
    }
    let decoded = buf.next_line().expect("complete line");
    assert_eq!(
        parse_sse_line(&decoded),
        SseEvent::Content("Latency — 42ms → 🚀 ok".into())
    );
}

#[test]
fn stream_accumulator_handles_openai_chunks_ollama_index0_and_gemini_thought_signature() {
    let mut acc = StreamAccumulator::new();
    for raw in [
        r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"list_alerts","arguments":"{\"pro"},"extra_content":{"google":{"thought_signature":"sig_abc"}}}]}}]}"#,
        r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"ject\":\"p1\"}"}}]}}]}"#,
        r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"list_traces","arguments":"{\"project\":\"p2\"}"}}]}}]}"#,
        r#"data: {"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":25,"total_tokens":125}}"#,
    ] {
        if let SseDelta::Chunk(c) = parse_sse_delta(raw) {
            acc.apply(c);
        }
    }
    let resp = acc.finish();
    assert_eq!(resp.tool_calls.len(), 2);
    assert_eq!(resp.tool_calls[0].id, "c1");
    assert_eq!(resp.tool_calls[0].name, "list_alerts");
    assert_eq!(resp.tool_calls[0].arguments["project"], "p1");
    assert_eq!(
        resp.tool_calls[0].extra_content,
        Some(json!({"google": {"thought_signature": "sig_abc"}}))
    );
    assert_eq!(resp.tool_calls[1].id, "call_1");
    assert_eq!(resp.tool_calls[1].name, "list_traces");
    assert_eq!(resp.tool_calls[1].arguments["project"], "p2");
    assert_eq!(resp.finish_reason.as_deref(), Some("stop"));
    assert_eq!(resp.usage.unwrap().total_tokens, 125);
}

#[test]
fn vertex_url_resolution_global_and_regional() {
    let mut c = AiConfig {
        enabled: true,
        auth: AiAuthMode::GcpAdc,
        model: "gemini-2.5-flash".into(),
        ..Default::default()
    };
    assert_eq!(
        c.resolve_base_url(Some("demo-proj")).unwrap(),
        "https://aiplatform.googleapis.com/v1/projects/demo-proj/locations/global/endpoints/openapi"
    );
    c.vertex_location = "us-central1".into();
    c.vertex_project = Some("explicit-proj".into());
    assert_eq!(
        c.resolve_base_url(Some("demo-proj")).unwrap(),
        "https://us-central1-aiplatform.googleapis.com/v1/projects/explicit-proj/locations/us-central1/endpoints/openapi"
    );
}

#[test]
fn disabled_client_errors() {
    let c = AiConfig {
        enabled: false,
        ..Default::default()
    };
    assert!(matches!(Client::new(&c), Err(AiError::Disabled)));
}

#[test]
fn config_defaults() {
    let c = AiConfig::default();
    assert!(!c.enabled);
    assert_eq!(c.api_key_env, "OPENAI_API_KEY");
    assert_eq!(c.auth, AiAuthMode::ApiKey);
    assert_eq!(c.vertex_location, "global");
    assert_eq!(c.max_turns, 12);
    assert!(c.base_url.starts_with("https://"));
    assert!(c.timeout_secs > 0);
}

#[test]
fn prompt_redacts_and_structures() {
    let facts = Facts {
        kind: "run".into(),
        name: "api".into(),
        project: "p".into(),
        ..Default::default()
    };
    let findings = vec![finding("Alert firing", "password=hunter2 leaked")];
    let msgs = ai_prompt(&facts, &findings);
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].role, Role::System);
    assert_eq!(msgs[1].role, Role::User);
    assert!(msgs[1].content.contains("Alert firing"));
    assert!(msgs[1].content.contains("[REDACTED]"));
    assert!(!msgs[1].content.contains("hunter2"));
    assert!(msgs[1].content.contains("api"));
}

#[tokio::test]
async fn chat_parses_content_and_tool_calls() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{
                "message": {
                    "content": "hello",
                    "tool_calls": [{"id":"call_1","function":{"name":"get_resource","arguments": r#"{"name":"x"}"#}}]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        })))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let resp = client.chat(&[Message::user("hi")], &[]).await.unwrap();
    assert_eq!(resp.content, "hello");
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(resp.tool_calls[0].name, "get_resource");
    assert_eq!(resp.tool_calls[0].arguments["name"], "x");
    assert_eq!(resp.finish_reason.as_deref(), Some("tool_calls"));
    assert_eq!(resp.usage.unwrap().total_tokens, 15);
}

#[tokio::test]
async fn chat_stream_yields_content() {
    let server = MockServer::start().await;
    let body = "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"world\"}}]}\n\ndata: [DONE]\n\n";
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(body),
        )
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let resp = client
        .chat_stream(&[Message::user("hi")], &[])
        .await
        .unwrap();
    let chunks: Vec<String> = content_stream(resp).map(|r| r.unwrap()).collect().await;
    assert_eq!(chunks.join(""), "Hello world");
}

#[tokio::test]
async fn client_retries_429_and_503_but_fails_500() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(503).set_body_string("overloaded"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"choices":[{"message":{"content":"recovered"}}]})),
        )
        .mount(&server)
        .await;

    let client = Client::new(&cfg(&server.uri()))
        .unwrap()
        .with_retry_delays(vec![Duration::from_millis(2), Duration::from_millis(2)]);
    let resp = client.chat(&[Message::user("hi")], &[]).await.unwrap();
    assert_eq!(resp.content, "recovered");

    let server500 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server500)
        .await;
    let client500 = Client::new(&cfg(&server500.uri()))
        .unwrap()
        .with_retry_delays(vec![Duration::from_millis(2)]);
    let err = client500
        .chat(&[Message::user("hi")], &[])
        .await
        .unwrap_err();
    assert!(matches!(err, AiError::Http { status: 500, .. }));
    assert_eq!(server500.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn vertex_gcp_adc_sends_bearer_token_quota_header_and_prefixes_gemini_model() {
    let server = MockServer::start().await;
    let base = format!(
        "{}/v1/projects/p1/locations/global/endpoints/openapi",
        server.uri()
    );
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/p1/locations/global/endpoints/openapi/chat/completions",
        ))
        .and(header("authorization", "Bearer static-adc-tok"))
        .and(header("x-goog-user-project", "p1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"choices":[{"message":{"content":"vertex-ok"}}]})),
        )
        .mount(&server)
        .await;

    let c = AiConfig {
        enabled: true,
        base_url: base,
        model: "gemini-2.5-flash".into(),
        auth: AiAuthMode::GcpAdc,
        vertex_project: Some("p1".into()),
        ..Default::default()
    };
    let tokens = Arc::new(TokenProvider::static_token("static-adc-tok"));
    let client = Client::build(&c, Some(tokens), None).await.unwrap();
    assert_eq!(client.model(), "google/gemini-2.5-flash");
    let resp = client.chat(&[Message::user("hi")], &[]).await.unwrap();
    assert_eq!(resp.content, "vertex-ok");
}

#[tokio::test]
async fn assistant_tool_only_sends_null_content_and_echoes_extra_content() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"choices":[{"message":{"content":"ok"}}]})),
        )
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let mut tc = ToolCall::new("c1", "list_alerts", json!({"project": "p"}));
    tc.extra_content = Some(json!({"google": {"thought_signature": "sig_xyz"}}));
    let history = vec![
        Message::user("check"),
        Message::assistant_with_tool_calls("", vec![tc]),
        Message::tool("c1", "{}"),
    ];
    client.chat(&history, &[]).await.unwrap();
    let reqs = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    let assistant = &body["messages"][1];
    assert!(assistant["content"].is_null());
    assert_eq!(
        assistant["tool_calls"][0]["extra_content"]["google"]["thought_signature"],
        "sig_xyz"
    );
}

#[tokio::test]
async fn request_body_has_model_stream_tools_no_mutating() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"choices":[{"message":{"content":"ok"}}]})),
        )
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let tools = vec![ToolDef {
        name: "t".into(),
        description: "d".into(),
        parameters: json!({}),
        mutating: true,
    }];
    client.chat(&[Message::user("hi")], &tools).await.unwrap();
    let reqs = server.received_requests().await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["model"], "test-model");
    assert_eq!(body["stream"], false);
    assert_eq!(body["tools"][0]["type"], "function");
    assert_eq!(body["tools"][0]["function"]["name"], "t");
    assert!(body["tools"][0]["function"].get("mutating").is_none());
}
