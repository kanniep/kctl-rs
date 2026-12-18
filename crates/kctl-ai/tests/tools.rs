//! GcpTools executor tests: wiremock GCP endpoints + static-token client + staged proposals.

use std::sync::Arc;

use kctl_ai::tools::{
    AgentContext, GcpTools, SelectedResourceContext, StagedPayload, build_system_prompt,
    cap_tool_output, gcp_tools,
};
use kctl_ai::{ToolCall, ToolExecutor};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn client() -> Arc<GcpClient> {
    Arc::new(
        GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
            .await
            .unwrap(),
    )
}

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall::new("c1", name, arguments)
}

#[test]
fn registry_classifies_read_and_mutating_tools() {
    let tools = gcp_tools();
    assert_eq!(tools.len(), 17);

    let mutating: Vec<&str> = tools
        .iter()
        .filter(|t| t.mutating)
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(
        mutating,
        vec![
            "scale_service",
            "plan_cloudrun_mutation",
            "plan_maintenance_mutation"
        ]
    );

    let alerts = tools.iter().find(|t| t.name == "list_alerts").unwrap();
    assert!(!alerts.mutating);
}

#[test]
fn system_prompt_embeds_redacted_context_without_branding() {
    let ctx = AgentContext::default()
        .with_default_project("demo-proj")
        .with_active_view("run")
        .with_selected(SelectedResourceContext {
            kind: "cloudrun_service".into(),
            project: "demo-proj".into(),
            location: "us-central1".into(),
            name: "checkout".into(),
            summary: Some("token ya29.a0AfBcD1234567890".into()),
        });
    let prompt = build_system_prompt(&ctx);
    assert!(prompt.contains("demo-proj"));
    assert!(prompt.contains("cloudrun_service demo-proj/us-central1/checkout"));
    assert!(prompt.contains("[REDACTED]"));
    assert!(!prompt.contains("ya29.a0AfBcD1234567890"));
}

#[test]
fn cap_tool_output_preserves_valid_json_under_budget() {
    let big = json!({
        "items": (0..200).map(|i| json!({"id": i, "payload": "x".repeat(64)})).collect::<Vec<_>>()
    });
    let capped = cap_tool_output(&big, 1024);
    assert!(capped.len() <= 1024);
    let parsed: Value = serde_json::from_str(&capped).expect("valid JSON");
    assert_eq!(parsed["truncated"], true);
}

#[tokio::test]
async fn read_tools_observability_and_staged_dry_run_proposals() {
    let _guard = ENV_LOCK.lock().await;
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
        std::env::set_var("KCTL_STORAGE_ENDPOINT", format!("{}/gcs", server.uri()));
    }
    Mock::given(method("GET"))
        .and(path("/mon/projects/p/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "alerts": [
                {"name":"projects/p/alerts/a1","state":"OPEN","policyName":"HighLatency","conditionName":"C","summary":"high latency"},
                {"name":"projects/p/alerts/ya29.a0AfBcD1234567890","state":"OPEN","policyName":"P","conditionName":"C","summary":"x"}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/trace/projects/p/traces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/trace/projects/p/traces/t-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "traceId": "t-123",
            "spans": [
                {"spanId": "1", "name": "GET /checkout", "startTime": "2026-01-01T00:00:00Z", "endTime": "2026-01-01T00:00:02Z"}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/log/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {"timestamp": "2026-01-01T00:00:01Z", "severity": "ERROR", "textPayload": "db timeout"}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/er/projects/p/groupStats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "errorGroupStats": [
                {"group": {"groupId": "g1", "name": "TimeoutError"}, "count": 7}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gcs/storage/v1/b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"name": "logs-archive", "location": "US", "storageClass": "STANDARD"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/p/locations/l/services/api"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name":"projects/p/locations/l/services/api",
            "ingress": "INGRESS_TRAFFIC_ALL",
            "template":{
                "scaling":{"minInstanceCount":0,"maxInstanceCount":5},
                "containers":[{"image":"us-docker.pkg.dev/p/app/api:v1","env":[{"name":"DB_HOST","value":"secret"}]}]
            }
        })))
        .mount(&server)
        .await;

    let ctx = AgentContext::default().with_default_project("p");
    let exec = GcpTools::with_context(client().await, ctx);

    // Default project from AgentContext works when "project" is omitted.
    let alerts = exec.execute(&call("list_alerts", json!({}))).await;
    assert!(!alerts.blocked);
    assert!(alerts.output.contains("a1"));
    assert!(alerts.output.contains("[REDACTED]"));
    assert!(!alerts.output.contains("ya29.a0AfBcD1234567890"));

    let logs = exec
        .execute(&call("query_logs", json!({"severity": "ERROR"})))
        .await;
    assert!(logs.output.contains("db timeout"));

    let er = exec.execute(&call("list_error_groups", json!({}))).await;
    assert!(er.output.contains("TimeoutError"));

    let trace = exec
        .execute(&call("get_trace", json!({"trace_id": "t-123"})))
        .await;
    assert!(trace.output.contains("GET /checkout"));

    let gcs = exec.execute(&call("list_storage", json!({}))).await;
    assert!(gcs.output.contains("logs-archive"));

    let inspected = exec
        .execute(&call(
            "inspect_cloudrun",
            json!({"location": "l", "service": "api"}),
        ))
        .await;
    assert!(inspected.output.contains("DB_HOST"));
    assert!(!inspected.output.contains("secret"));

    let inv = exec
        .execute(&call(
            "investigate_service",
            json!({"location": "l", "service": "api"}),
        ))
        .await;
    assert!(inv.output.contains("pulse"));
    assert!(inv.output.contains("findings"));

    let scale = exec
        .execute(&call(
            "scale_service",
            json!({"location":"l","service":"api","min":1}),
        ))
        .await;
    assert!(scale.blocked);
    assert!(scale.output.contains("dry_run"));
    assert!(scale.output.contains("--apply"));

    let cr_mut = exec
        .execute(&call(
            "plan_cloudrun_mutation",
            json!({"action":"set-ingress","location":"l","service":"api","ingress":"internal"}),
        ))
        .await;
    assert!(cr_mut.blocked);

    let proposals = exec.take_proposals();
    assert_eq!(proposals.len(), 2);
    assert_eq!(proposals[0].tool, "scale_service");
    assert!(matches!(
        proposals[0].payload,
        StagedPayload::CloudRun { .. }
    ));
    assert_eq!(proposals[1].tool, "plan_cloudrun_mutation");
    assert!(exec.proposals().is_empty());
}

#[tokio::test]
async fn multi_scope_discovery_metrics_nat_and_maintenance_proposals() {
    let _guard = ENV_LOCK.lock().await;
    let server = MockServer::start().await;
    unsafe {
        std::env::set_var("KCTL_CAI_ENDPOINT", format!("{}/cai", server.uri()));
        std::env::set_var("KCTL_RUN_ENDPOINT", format!("{}/run", server.uri()));
        std::env::set_var("KCTL_MONITORING_ENDPOINT", format!("{}/mon", server.uri()));
        std::env::set_var("KCTL_SQL_ENDPOINT", format!("{}/sql", server.uri()));
    }
    Mock::given(method("GET"))
        .and(path("/cai/v1/projects/p1:searchAllResources"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                {
                    "name": "//run.googleapis.com/projects/p1/locations/us-central1/services/web",
                    "assetType": "run.googleapis.com/Service",
                    "project": "projects/p1",
                    "location": "us-central1",
                    "displayName": "web"
                },
                {
                    "name": "//sqladmin.googleapis.com/projects/p1/instances/db-primary",
                    "assetType": "sqladmin.googleapis.com/Instance",
                    "project": "projects/p1",
                    "location": "us-central1",
                    "displayName": "db-primary"
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/p1/locations/-/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "services": [
                {
                    "name": "projects/p1/locations/us-central1/services/web",
                    "template": {"scaling": {"minInstanceCount": 3, "maxInstanceCount": 10}}
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/p1/locations/-/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobs": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/p1/timeSeries"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "timeSeries": [
                {"points": [{"interval": {"endTime": "2026-01-01T00:00:00Z"}, "value": {"doubleValue": 42.5}}]}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/p1/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                {
                    "name": "db-primary",
                    "project": "p1",
                    "region": "us-central1",
                    "state": "RUNNABLE",
                    "databaseVersion": "POSTGRES_16",
                    "settings": {"tier": "db-custom-2-8192"}
                }
            ]
        })))
        .mount(&server)
        .await;

    let mut mode_map = std::collections::BTreeMap::new();
    mode_map.insert("p1".into(), "pro".into());
    let ctx = AgentContext::default()
        .with_default_project("p1")
        .with_mode_map(mode_map);
    let exec = GcpTools::with_context(client().await, ctx);

    let scope_out = exec
        .execute(&call("resolve_scope", json!({"projects": ["p1"]})))
        .await;
    assert!(scope_out.output.contains("p1"));

    let cai_out = exec
        .execute(&call("search_assets", json!({"text": "web"})))
        .await;
    assert!(cai_out.output.contains("web"));

    let cr_list = exec
        .execute(&call("list_cloudrun", json!({"kind": "service"})))
        .await;
    assert!(cr_list.output.contains("web"));

    let nat = exec.execute(&call("cloudrun_nat_audit", json!({}))).await;
    assert!(nat.output.contains("total_min_instances"));

    let metrics = exec
        .execute(&call(
            "query_metrics",
            json!({"service_kind": "run", "name": "web", "location": "us-central1", "range": "1h"}),
        ))
        .await;
    assert!(metrics.output.contains("42.5"));

    let ma_list = exec
        .execute(&call("list_maintenance", json!({"service": "sql"})))
        .await;
    assert!(ma_list.output.contains("db-primary"));

    let ma_plan = exec
        .execute(&call(
            "plan_maintenance_mutation",
            json!({"service": "sql", "action": "set-window", "day": "SUN", "hour": 3}),
        ))
        .await;
    assert!(ma_plan.blocked);
    assert!(ma_plan.output.contains("set_maintenance_window"));
    let proposals = exec.take_proposals();
    assert_eq!(proposals.len(), 1);
    assert!(matches!(
        proposals[0].payload,
        StagedPayload::Maintenance { .. }
    ));
}

#[tokio::test]
async fn missing_arg_unknown_tool_and_error_redaction() {
    let exec = GcpTools::new(client().await);
    let missing = exec.execute(&call("list_alerts", json!({}))).await;
    assert!(
        missing
            .output
            .contains("missing required argument: project")
    );
    let unknown = exec
        .execute(&call("bogus_ya29.a0AfBcD1234567890", json!({})))
        .await;
    assert!(unknown.output.contains("unknown tool"));
    assert!(unknown.output.contains("[REDACTED]"));
    assert!(!unknown.output.contains("ya29.a0AfBcD1234567890"));

    let no_scale = exec
        .execute(&call(
            "scale_service",
            json!({"project":"p","location":"l","service":"api"}),
        ))
        .await;
    assert!(no_scale.output.contains("provide min and/or max"));
}
