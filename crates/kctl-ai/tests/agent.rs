//! Agent loop tests: streaming SSE tool calls, parallel execution, malformed JSON self-repair, loop-breaker.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kctl_ai::agent::{AgentOptions, AgentProgress, ToolExecutor, ToolOutcome, run_agent};
use kctl_ai::types::{Message, ToolCall, ToolDef};
use kctl_ai::{AiError, Client};
use kctl_core::config::AiConfig;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn cfg(base: &str) -> AiConfig {
    AiConfig {
        enabled: true,
        base_url: base.into(),
        model: "test-model".into(),
        api_key_env: "KCTL_TEST_UNSET_KEY".into(),
        timeout_secs: 5,
        ..Default::default()
    }
}

fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "list_alerts".into(),
            description: "list alerts".into(),
            parameters: json!({"type":"object","properties":{"project":{"type":"string"}}}),
            mutating: false,
        },
        ToolDef {
            name: "scale_run".into(),
            description: "scale a service".into(),
            parameters: json!({"type":"object"}),
            mutating: true,
        },
    ]
}

struct MockExec {
    calls: AtomicUsize,
}

impl MockExec {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }
}

impl ToolExecutor for MockExec {
    async fn execute(&self, call: &ToolCall) -> ToolOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if call.name == "scale_run" {
            ToolOutcome::blocked("dry-run plan: min 0 -> 1 (not executed; requires --apply)")
        } else if call.name == "slow_read" {
            tokio::time::sleep(Duration::from_millis(60)).await;
            ToolOutcome::ok(json!({"ok": call.arguments["id"]}).to_string())
        } else {
            ToolOutcome::ok("{\"alerts\":[]}")
        }
    }
}

fn tool_call_response(name: &str, args: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "choices": [{
            "message": {
                "content": "",
                "tool_calls": [{
                    "id": "c1", "type": "function",
                    "function": { "name": name, "arguments": args.to_string() }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    }))
}

fn final_response(text: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "choices": [{ "message": { "content": text }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30 }
    }))
}

#[tokio::test]
async fn agent_runs_read_tool_then_answers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(tool_call_response("list_alerts", json!({"project":"p"})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(final_response("All clear."))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let mut events: Vec<AgentProgress> = Vec::new();
    let exec = MockExec::new();
    let report = run_agent(
        &client,
        vec![Message::user("any alerts?")],
        &tools(),
        &exec,
        AgentOptions::default(),
        |p| events.push(p),
    )
    .await
    .unwrap();
    assert_eq!(report.final_text, "All clear.");
    assert_eq!(report.turns, 1);
    assert_eq!(report.actions.len(), 1);
    assert_eq!(report.actions[0].name, "list_alerts");
    assert!(!report.actions[0].blocked);
    assert_eq!(report.usage.total_tokens, 30);
    // system spotlight addendum + user + assistant(tool_calls) + tool + final assistant
    assert_eq!(report.messages.len(), 5);
    assert_eq!(report.messages[0].role, kctl_ai::Role::System);
    assert!(report.messages[0].content.contains("UNTRUSTED_TOOL_DATA"));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AgentProgress::ToolCall { name, .. } if name == "list_alerts"))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AgentProgress::ToolResult { blocked: false, .. }))
    );
}

#[tokio::test]
async fn agent_streams_sse_tool_calls_and_answer_deltas() {
    let server = MockServer::start().await;
    let sse_turn_1 = [
        r#"data: {"choices":[{"delta":{"content":"Checking..."}}]}"#,
        r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"tc_1","function":{"name":"list_alerts","arguments":"{\"pro"}}]}}]}"#,
        r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"ject\":\"p1\"}"}}]},"finish_reason":"stop"}]}"#,
        "data: [DONE]",
        "",
    ].join("\n\n");
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse_turn_1),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let sse_turn_2 = [
        r#"data: {"choices":[{"delta":{"content":"Zero "}}]}"#,
        r#"data: {"choices":[{"delta":{"content":"alerts."}}]}"#,
        "data: [DONE]",
        "",
    ]
    .join("\n\n");
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse_turn_2),
        )
        .mount(&server)
        .await;

    let client = Client::new(&cfg(&server.uri())).unwrap();
    let mut deltas = Vec::new();
    let exec = MockExec::new();
    let report = run_agent(
        &client,
        vec![Message::user("check p1")],
        &tools(),
        &exec,
        AgentOptions::default(),
        |p| {
            if let AgentProgress::AssistantDelta(d) = p {
                deltas.push(d);
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(report.final_text, "Zero alerts.");
    assert_eq!(report.turns, 1);
    assert_eq!(deltas, vec!["Checking...", "Zero ", "alerts."]);
}

#[tokio::test]
async fn agent_executes_multi_tool_calls_in_parallel_and_caches_duplicates() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{
                "message": {
                    "content": null,
                    "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "slow_read", "arguments": "{\"id\":1}"}},
                        {"id": "c2", "type": "function", "function": {"name": "slow_read", "arguments": "{\"id\":2}"}},
                        {"id": "c3", "type": "function", "function": {"name": "slow_read", "arguments": "{\"id\":3}"}}
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{
                "message": {
                    "content": null,
                    "tool_calls": [
                        {"id": "c4", "type": "function", "function": {"name": "slow_read", "arguments": "{\"id\":1}"}}
                    ]
                },
                "finish_reason": "tool_calls"
            }]
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(final_response("synthesized"))
        .mount(&server)
        .await;

    let client = Client::new(&cfg(&server.uri())).unwrap();
    let exec = MockExec::new();
    let started = std::time::Instant::now();
    let report = run_agent(
        &client,
        vec![Message::user("parallel")],
        &tools(),
        &exec,
        AgentOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.final_text, "synthesized");
    assert_eq!(exec.calls.load(Ordering::SeqCst), 3);
    assert!(
        report.actions[3]
            .output
            .contains("identical read tool call already executed")
    );
    assert!(started.elapsed() < Duration::from_millis(170));
}

#[tokio::test]
async fn agent_self_repairs_malformed_json_tool_arguments() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{
                "message": {
                    "content": null,
                    "tool_calls": [{
                        "id": "bad1",
                        "type": "function",
                        "function": {"name": "list_alerts", "arguments": "{project: broken"}
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(final_response("fixed"))
        .mount(&server)
        .await;

    let client = Client::new(&cfg(&server.uri())).unwrap();
    let exec = MockExec::new();
    let report = run_agent(
        &client,
        vec![Message::user("check")],
        &tools(),
        &exec,
        AgentOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.final_text, "fixed");
    assert_eq!(exec.calls.load(Ordering::SeqCst), 0);
    assert!(report.actions[0].output.contains("invalid_json_arguments"));
}

#[tokio::test]
async fn agent_blocks_mutating_tool() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(tool_call_response(
            "scale_run",
            json!({"project":"p","service":"api","min":1}),
        ))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(final_response("Preview ready."))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let exec = MockExec::new();
    let report = run_agent(
        &client,
        vec![Message::user("scale api")],
        &tools(),
        &exec,
        AgentOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert!(report.actions[0].blocked);
    assert!(report.actions[0].output.contains("--apply"));
}

#[tokio::test]
async fn agent_turn_limit_aborts() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(tool_call_response("scale_run", json!({"project":"p"})))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let exec = MockExec::new();
    let err = run_agent(
        &client,
        vec![Message::user("loop")],
        &tools(),
        &exec,
        AgentOptions::with_max_turns(2),
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(matches!(err, AiError::TurnLimit(2)));
}

#[tokio::test]
async fn assistant_tool_calls_and_tool_result_wire_shape() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(tool_call_response("list_alerts", json!({"project":"p"})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(final_response("done"))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let exec = MockExec::new();
    run_agent(
        &client,
        vec![Message::user("q")],
        &tools(),
        &exec,
        AgentOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    let reqs = server.received_requests().await.unwrap();
    let second: Value = serde_json::from_slice(&reqs[1].body).unwrap();
    let msgs = second["messages"].as_array().unwrap();
    let assistant = msgs.iter().find(|m| m["role"] == "assistant").unwrap();
    assert!(assistant["content"].is_null());
    assert_eq!(assistant["tool_calls"][0]["type"], "function");
    assert_eq!(
        assistant["tool_calls"][0]["function"]["name"],
        "list_alerts"
    );
    assert!(assistant["tool_calls"][0]["function"]["arguments"].is_string());
    let tool_msg = msgs.iter().find(|m| m["role"] == "tool").unwrap();
    assert_eq!(tool_msg["tool_call_id"], "c1");
}
