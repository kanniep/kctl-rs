//! Agent loop tests: mock executor + wiremock provider.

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

struct MockExec;
impl ToolExecutor for MockExec {
    async fn execute(&mut self, call: &ToolCall) -> ToolOutcome {
        if call.name == "scale_run" {
            ToolOutcome::blocked("dry-run plan: min 0 -> 1 (not executed; requires --apply)")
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
        "choices": [{ "message": { "content": text }, "finish_reason": "stop" }]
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
    let report = run_agent(
        &client,
        vec![Message::user("any alerts?")],
        &tools(),
        &mut MockExec,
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
    let report = run_agent(
        &client,
        vec![Message::user("scale api")],
        &tools(),
        &mut MockExec,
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
        .respond_with(tool_call_response("list_alerts", json!({"project":"p"})))
        .mount(&server)
        .await;
    let client = Client::new(&cfg(&server.uri())).unwrap();
    let err = run_agent(
        &client,
        vec![Message::user("loop")],
        &tools(),
        &mut MockExec,
        AgentOptions { max_turns: 2 },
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
    run_agent(
        &client,
        vec![Message::user("q")],
        &tools(),
        &mut MockExec,
        AgentOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    let reqs = server.received_requests().await.unwrap();
    let second: Value = serde_json::from_slice(&reqs[1].body).unwrap();
    let msgs = second["messages"].as_array().unwrap();
    let assistant = msgs.iter().find(|m| m["role"] == "assistant").unwrap();
    assert_eq!(assistant["tool_calls"][0]["type"], "function");
    assert_eq!(
        assistant["tool_calls"][0]["function"]["name"],
        "list_alerts"
    );
    assert!(assistant["tool_calls"][0]["function"]["arguments"].is_string());
    let tool_msg = msgs.iter().find(|m| m["role"] == "tool").unwrap();
    assert_eq!(tool_msg["tool_call_id"], "c1");
}
