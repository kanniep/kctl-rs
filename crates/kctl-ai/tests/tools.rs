//! GcpTools executor tests: wiremock GCP endpoints + static-token client.

use std::sync::Arc;

use kctl_ai::tools::{GcpTools, gcp_tools};
use kctl_ai::{ToolCall, ToolExecutor};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> Arc<GcpClient> {
    Arc::new(
        GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
            .await
            .unwrap(),
    )
}

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: "c1".into(),
        name: name.into(),
        arguments,
    }
}

#[test]
fn registry_marks_scale_mutating() {
    let tools = gcp_tools();
    let scale = tools.iter().find(|t| t.name == "scale_service").unwrap();
    assert!(scale.mutating);
    let alerts = tools.iter().find(|t| t.name == "list_alerts").unwrap();
    assert!(!alerts.mutating);
    assert_eq!(tools.len(), 4);
}

#[tokio::test]
async fn read_tools_and_dry_run_scale() {
    let server = MockServer::start().await;
    unsafe {
        std::env::set_var("KCTL_MONITORING_ENDPOINT", format!("{}/mon", server.uri()));
        std::env::set_var("KCTL_TRACE_ENDPOINT", format!("{}/trace", server.uri()));
        std::env::set_var("KCTL_RUN_ENDPOINT", format!("{}/run", server.uri()));
        std::env::set_var("KCTL_LOGGING_ENDPOINT", format!("{}/log", server.uri()));
        std::env::set_var(
            "KCTL_ERRORREPORTING_ENDPOINT",
            format!("{}/er", server.uri()),
        );
    }
    Mock::given(method("GET")).and(path("/mon/projects/p/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "alerts": [
                {"name":"projects/p/alerts/a1","state":"OPEN","policyName":"P","conditionName":"C","summary":"high latency"},
                {"name":"projects/p/alerts/ya29.a0AfBcD1234567890","state":"OPEN","policyName":"P","conditionName":"C","summary":"x"}
            ]
        }))).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/trace/projects/p/traces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/p/locations/l/services/api"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name":"projects/p/locations/l/services/api",
            "template":{"scaling":{"minInstanceCount":0,"maxInstanceCount":5}}
        })))
        .mount(&server)
        .await;

    let mut exec = GcpTools::new(client().await);

    let alerts = exec
        .execute(&call("list_alerts", json!({"project":"p"})))
        .await;
    assert!(!alerts.blocked);
    assert!(alerts.output.contains("a1"));
    // redaction: the embedded GCP token in the second alert name is masked.
    assert!(alerts.output.contains("[REDACTED]"));
    assert!(!alerts.output.contains("ya29.a0AfBcD1234567890"));

    let traces = exec
        .execute(&call("list_traces", json!({"project":"p"})))
        .await;
    assert!(!traces.blocked);
    assert!(traces.output.contains("traces"));

    let scale = exec
        .execute(&call(
            "scale_service",
            json!({"project":"p","location":"l","service":"api","min":1}),
        ))
        .await;
    assert!(scale.blocked);
    assert!(scale.output.contains("dry_run"));
    assert!(scale.output.contains("--apply"));
}

#[tokio::test]
async fn missing_arg_and_unknown_tool_are_errors() {
    let mut exec = GcpTools::new(client().await);
    let missing = exec.execute(&call("list_alerts", json!({}))).await;
    assert!(
        missing
            .output
            .contains("missing required argument: project")
    );
    let unknown = exec.execute(&call("bogus", json!({}))).await;
    assert!(unknown.output.contains("unknown tool: bogus"));
    let no_scale = exec
        .execute(&call(
            "scale_service",
            json!({"project":"p","location":"l","service":"api"}),
        ))
        .await;
    assert!(no_scale.output.contains("provide min and/or max"));
}
