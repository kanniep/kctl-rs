//! kctl-ai unit + mock-server tests.

use futures::StreamExt;
use kctl_ai::explain::ai_prompt;
use kctl_ai::provider::content_stream;
use kctl_ai::stream::{SseEvent, parse_sse_line};
use kctl_ai::{AiError, Client, Message, Role, ToolDef};
use kctl_core::config::AiConfig;
use kctl_resources::explain::{Facts, Finding, Severity};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn cfg(base: &str) -> AiConfig {
    AiConfig {
        enabled: true,
        base_url: base.into(),
        model: "test-model".into(),
        api_key_env: "KCTL_AI_TEST_KEY_UNSET".into(),
        timeout_secs: 10,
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
            }]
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
}

#[tokio::test]
async fn chat_stream_yields_content() {
    let server = MockServer::start().await;
    let body = r#"data: {"choices":[{"delta":{"content":"Hello "}}]}

data: {"choices":[{"delta":{"content":"world"}}]}

data: [DONE]

"#;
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
async fn http_error_maps() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let err = client.chat(&[Message::user("hi")], &[]).await.unwrap_err();
    assert!(matches!(err, AiError::Http { status: 500, .. }));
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
