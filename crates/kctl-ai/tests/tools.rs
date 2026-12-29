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
    assert_eq!(tools.len(), 31);

    let mutating: Vec<&str> = tools
        .iter()
        .filter(|t| t.mutating)
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(
        mutating,
        vec![
            "plan_storage_harden",
            "scale_service",
            "plan_cloudrun_mutation",
            "plan_maintenance_mutation",
            "plan_iam_mutation",
            "plan_role_permission_update",
            "plan_secret_mutation"
        ]
    );

    for read_name in [
        "list_alerts",
        "list_storage",
        "audit_storage",
        "preview_storage",
        "list_secrets",
        "inspect_secret",
        "audit_secrets",
    ] {
        let def = tools.iter().find(|t| t.name == read_name).unwrap();
        assert!(!def.mutating, "{read_name} must be non-mutating");
    }
}

#[test]
fn security_invariant_no_storage_upload_delete_apply_tool_and_prompt_enforces_boundary() {
    let tools = gcp_tools();
    let forbidden_substrings = [
        "upload_storage",
        "storage_upload",
        "upload_object",
        "delete_storage",
        "storage_delete",
        "delete_object",
        "apply_storage",
        "storage_apply",
        "write_storage",
        "put_object",
    ];
    for tool in &tools {
        let lower = tool.name.to_ascii_lowercase();
        for forbidden in forbidden_substrings {
            assert!(
                !lower.contains(forbidden),
                "registered AI tool {:?} violates no-storage-write invariant (matched {:?})",
                tool.name,
                forbidden
            );
        }
    }

    let prompt = build_system_prompt(&AgentContext::default());
    assert!(prompt.contains("plan_storage_harden"));
    assert!(prompt.contains("preview_storage"));
    assert!(prompt.contains("<= 64 KiB"));
    assert!(prompt.contains("kctl gcp storage"));
    assert!(prompt.contains("kctl aws s3"));
}

#[test]
fn security_invariant_no_secret_payload_tool_and_prompt_enforces_boundary() {
    let tools = gcp_tools();
    let forbidden_substrings = [
        "access_secret",
        "reveal_secret",
        "read_secret_value",
        "get_secret_value",
        "secret_payload",
    ];
    for tool in &tools {
        let lower = tool.name.to_ascii_lowercase();
        for forbidden in forbidden_substrings {
            assert!(
                !lower.contains(forbidden),
                "registered AI tool {:?} violates no-secret-payload invariant (matched {:?})",
                tool.name,
                forbidden
            );
        }
    }

    let prompt = build_system_prompt(&AgentContext::default());
    let prompt_lower = prompt.to_ascii_lowercase();
    assert!(prompt.contains("list_secrets"));
    assert!(prompt.contains("inspect_secret"));
    assert!(prompt.contains("audit_secrets"));
    assert!(prompt.contains("plan_secret_mutation"));
    assert!(
        prompt_lower.contains("secret payload values are intentionally inaccessible"),
        "system prompt must explicitly state secret payloads are inaccessible to the agent"
    );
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
    assert!(prompt.contains("plan_iam_mutation"));
    assert!(prompt.contains(
        "IAM, Secret Manager, and Object Storage plan tools return dry-run plan JSON only"
    ));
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

#[tokio::test]
async fn iam_read_tools_and_dry_run_plan_tools_never_write() {
    let _guard = ENV_LOCK.lock().await;
    let server = MockServer::start().await;
    unsafe {
        std::env::set_var("KCTL_CAI_ENDPOINT", server.uri());
        std::env::set_var("KCTL_CRM_V3_ENDPOINT", server.uri());
        std::env::set_var("KCTL_IAM_ENDPOINT", server.uri());
    }
    Mock::given(method("POST"))
        .and(path("/v3/projects/p1:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": 3,
            "etag": "e1",
            "bindings": [
                {"role": "roles/viewer", "members": ["user:a@example.com"]},
                {"role": "roles/owner", "members": ["allUsers"]}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p1/serviceAccounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accounts": [{
                "name": "projects/p1/serviceAccounts/sa@demo-alpha.iam.gserviceaccount.com",
                "projectId": "p1",
                "email": "sa@demo-alpha.iam.gserviceaccount.com",
                "displayName": "worker",
                "description": "batch worker"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/p1/serviceAccounts/sa@demo-alpha.iam.gserviceaccount.com/keys",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{
                "name": "projects/p1/serviceAccounts/sa@demo-alpha.iam.gserviceaccount.com/keys/k1",
                "keyType": "USER_MANAGED",
                "keyAlgorithm": "KEY_ALG_RSA_2048",
                "validAfterTime": "2020-01-01T00:00:00Z"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/roles"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roles": [{
                "name": "roles/viewer",
                "title": "Viewer",
                "includedPermissions": ["resourcemanager.projects.get"]
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p1/roles"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roles": [{
                "name": "projects/p1/roles/customRole",
                "title": "Custom Role",
                "includedPermissions": ["storage.objects.get"],
                "stage": "GA"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/roles/viewer"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "roles/viewer",
            "title": "Viewer",
            "includedPermissions": ["resourcemanager.projects.get"]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/roles/editor"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "roles/editor",
            "title": "Editor",
            "includedPermissions": ["resourcemanager.projects.get", "storage.objects.get"]
        })))
        .mount(&server)
        .await;

    let ctx = AgentContext::default().with_default_project("p1");
    let exec = GcpTools::with_context(client().await, ctx);

    let search = exec
        .execute(&call("search_iam_policies", json!({"only_public": false})))
        .await;
    assert!(!search.blocked);
    assert!(search.output.contains("roles/viewer"));
    assert!(search.output.contains("allUsers"));
    assert!(search.output.contains("\"public\":1"));

    let dossier = exec
        .execute(&call(
            "analyze_iam_access",
            json!({"member": "user:a@example.com"}),
        ))
        .await;
    assert!(!dossier.blocked);
    assert!(dossier.output.contains("user:a@example.com"));
    assert!(dossier.output.contains("dossier"));

    let sas = exec
        .execute(&call(
            "list_service_accounts",
            json!({"include_keys": true}),
        ))
        .await;
    assert!(!sas.blocked);
    assert!(sas.output.contains("sa@demo-alpha.iam.gserviceaccount.com"));
    assert!(sas.output.contains("\"stale_key\":true"));
    assert!(sas.output.contains("\"stale_key_count\":1"));

    let roles = exec
        .execute(&call(
            "list_iam_roles",
            json!({"parents": ["predefined", "projects/p1"], "include_predefined": true}),
        ))
        .await;
    assert!(!roles.blocked);
    assert!(roles.output.contains("roles/viewer"));
    assert!(roles.output.contains("projects/p1/roles/customRole"));

    let described = exec
        .execute(&call(
            "describe_iam_role",
            json!({"role_name": "roles/viewer", "compare_to": "roles/editor"}),
        ))
        .await;
    assert!(!described.blocked);
    assert!(described.output.contains("storage.objects.get"));
    assert!(described.output.contains("added_permissions"));

    let policy_plan = exec
        .execute(&call(
            "plan_iam_mutation",
            json!({
                "action": "grant",
                "project": "p1",
                "member": "user:b@example.com",
                "roles": ["roles/viewer"],
                "expires_in_hours": 24,
                "target_mode": "direct"
            }),
        ))
        .await;
    assert!(policy_plan.blocked);
    assert!(policy_plan.output.contains("\"dry_run\":true"));
    assert!(policy_plan.output.contains("\"applied\":false"));
    assert!(policy_plan.output.contains("\"staged\":false"));
    assert!(policy_plan.output.contains("request.time < timestamp"));

    let role_plan = exec
        .execute(&call(
            "plan_role_permission_update",
            json!({
                "action": "create",
                "parent": "projects/p1",
                "role_id": "customRole2",
                "title": "Custom Role 2",
                "permissions": ["storage.objects.get"]
            }),
        ))
        .await;
    assert!(role_plan.blocked);
    assert!(role_plan.output.contains("\"dry_run\":true"));
    assert!(role_plan.output.contains("\"applied\":false"));
    assert!(role_plan.output.contains("projects/p1/roles/customRole2"));

    // IAM plan tools never stage proposals and never issue REST writes.
    assert!(exec.take_proposals().is_empty());
    let requests = server.received_requests().await.unwrap_or_default();
    assert!(
        requests
            .iter()
            .all(|r| !r.url.path().contains(":setIamPolicy"))
    );
    assert!(
        requests
            .iter()
            .all(|r| { r.method.as_str() != "POST" || r.url.path().ends_with(":getIamPolicy") })
    );
}

#[tokio::test]
async fn secret_manager_tools_are_metadata_only_and_dry_run_never_writes() {
    let _guard = ENV_LOCK.lock().await;
    let server = MockServer::start().await;
    unsafe {
        std::env::set_var("KCTL_SECRETMANAGER_ENDPOINT", server.uri());
    }

    Mock::given(method("GET"))
        .and(path("/v1/projects/p1/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [
                {
                    "name": "projects/p1/secrets/db-pass",
                    "createTime": "2025-01-01T00:00:00Z",
                    "labels": {"env": "prod", "team": "platform"},
                    "replication": {"automatic": {}},
                    "etag": "e-db"
                },
                {
                    "name": "projects/p1/secrets/api-key",
                    "createTime": "2025-02-01T00:00:00Z",
                    "labels": {"env": "dev"},
                    "replication": {
                        "automatic": {
                            "customerManagedEncryption": {
                                "kmsKeyName": "projects/p1/locations/global/keyRings/r/cryptoKeys/k"
                            }
                        }
                    },
                    "expireTime": "2020-01-01T00:00:00Z",
                    "etag": "e-api"
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/p1/secrets/db-pass"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/p1/secrets/db-pass",
            "createTime": "2025-01-01T00:00:00Z",
            "labels": {"env": "prod", "team": "platform"},
            "replication": {"automatic": {}},
            "etag": "e-db"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/p1/secrets/db-pass/versions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                {"name": "projects/p1/secrets/db-pass/versions/1", "state": "ENABLED", "createTime": "2025-01-01T00:00:00Z"},
                {"name": "projects/p1/secrets/db-pass/versions/2", "state": "ENABLED", "createTime": "2025-01-02T00:00:00Z"},
                {"name": "projects/p1/secrets/db-pass/versions/3", "state": "ENABLED", "createTime": "2025-01-03T00:00:00Z"},
                {"name": "projects/p1/secrets/db-pass/versions/4", "state": "ENABLED", "createTime": "2025-01-04T00:00:00Z"},
                {"name": "projects/p1/secrets/db-pass/versions/5", "state": "DISABLED", "createTime": "2025-01-05T00:00:00Z"}
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/p1/secrets/api-key/versions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                {"name": "projects/p1/secrets/api-key/versions/1", "state": "DISABLED", "createTime": "2025-02-01T00:00:00Z"}
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/p1/secrets/db-pass/versions/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/p1/secrets/db-pass/versions/2",
            "state": "ENABLED",
            "createTime": "2025-01-02T00:00:00Z",
            "etag": "v2"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/p1/secrets/db-pass/versions/5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/p1/secrets/db-pass/versions/5",
            "state": "DISABLED",
            "createTime": "2025-01-05T00:00:00Z",
            "etag": "v5"
        })))
        .mount(&server)
        .await;

    let ctx = AgentContext::default().with_default_project("p1");
    let exec = GcpTools::with_context(client().await, ctx);

    // 1. list_secrets with scope + label + include_versions
    let listed = exec
        .execute(&call(
            "list_secrets",
            json!({"scope": "projects/p1", "label": "env=prod", "include_versions": true, "limit": 10}),
        ))
        .await;
    assert!(!listed.blocked);
    let listed_v: Value = serde_json::from_str(&listed.output).unwrap();
    assert_eq!(listed_v["total"], 1);
    assert_eq!(listed_v["items"][0]["id"], "db-pass");
    assert_eq!(listed_v["items"][0]["version_counts"]["enabled"], 4);
    assert_eq!(listed_v["items"][0]["version_counts"]["disabled"], 1);
    assert!(listed_v["items"][0]["finding_count"].as_u64().unwrap() >= 1);

    // 2. inspect_secret
    let inspected = exec
        .execute(&call(
            "inspect_secret",
            json!({"project": "p1", "secret_id": "db-pass"}),
        ))
        .await;
    assert!(!inspected.blocked);
    let insp_v: Value = serde_json::from_str(&inspected.output).unwrap();
    assert_eq!(insp_v["metadata"]["id"], "db-pass");
    assert_eq!(insp_v["version_counts"]["enabled"], 4);
    assert_eq!(insp_v["versions"].as_array().unwrap().len(), 5);
    assert!(insp_v["findings"].to_string().contains("version_sprawl"));

    // 3. audit_secrets with severity filtering
    let audited = exec
        .execute(&call(
            "audit_secrets",
            json!({"scope": "p1", "max_enabled_versions": 3, "min_severity": "medium", "limit": 20}),
        ))
        .await;
    assert!(!audited.blocked);
    let aud_v: Value = serde_json::from_str(&audited.output).unwrap();
    assert_eq!(aud_v["scanned_count"], 2);
    assert_eq!(aud_v["severity_counts"]["high"], 2); // api-key: expired + no_enabled_versions
    assert_eq!(aud_v["severity_counts"]["medium"], 1); // db-pass: version_sprawl
    assert_eq!(aud_v["severity_counts"]["low"], 0);
    assert_eq!(aud_v["severity_counts"]["info"], 0);
    assert_eq!(aud_v["findings"][0]["severity"], "high");

    // 4a. plan_secret_mutation: disable_version
    let disable_plan = exec
        .execute(&call(
            "plan_secret_mutation",
            json!({"action": "disable_version", "project": "p1", "secret_id": "db-pass", "version_id": "2"}),
        ))
        .await;
    assert!(disable_plan.blocked);
    let dis_v: Value = serde_json::from_str(&disable_plan.output).unwrap();
    assert_eq!(dis_v["dry_run"], true);
    assert_eq!(dis_v["applied"], false);
    assert_eq!(dis_v["staged"], false);
    assert_eq!(
        dis_v["cli_command"],
        "kctl gcp secrets disable-version -p p1 db-pass --version 2 --apply"
    );
    assert_eq!(dis_v["plan"]["changes"][0]["disposition"], "will_change");

    // 4b. plan_secret_mutation: enable_version
    let enable_plan = exec
        .execute(&call(
            "plan_secret_mutation",
            json!({"action": "enable_version", "project": "p1", "secret_id": "db-pass", "version_id": "5"}),
        ))
        .await;
    assert!(enable_plan.blocked);
    let en_v: Value = serde_json::from_str(&enable_plan.output).unwrap();
    assert_eq!(en_v["dry_run"], true);
    assert_eq!(
        en_v["cli_command"],
        "kctl gcp secrets enable-version -p p1 db-pass --version 5 --apply"
    );
    assert_eq!(en_v["plan"]["changes"][0]["disposition"], "will_change");

    // 4c. plan_secret_mutation: destroy_version
    let destroy_plan = exec
        .execute(&call(
            "plan_secret_mutation",
            json!({"action": "destroy_version", "project": "p1", "secret_id": "db-pass", "version_id": "2"}),
        ))
        .await;
    assert!(destroy_plan.blocked);
    let dest_v: Value = serde_json::from_str(&destroy_plan.output).unwrap();
    assert_eq!(
        dest_v["cli_command"],
        "kctl gcp secrets destroy-version -p p1 db-pass --version 2 --apply"
    );
    assert_eq!(dest_v["plan"]["changes"][0]["disposition"], "will_change");

    // 4d. plan_secret_mutation: update_policy
    let policy_plan = exec
        .execute(&call(
            "plan_secret_mutation",
            json!({
                "action": "update_policy",
                "project": "p1",
                "secret_id": "db-pass",
                "rotation_period": "2592000s",
                "labels": {"owner": "sre"}
            }),
        ))
        .await;
    assert!(policy_plan.blocked);
    let pol_v: Value = serde_json::from_str(&policy_plan.output).unwrap();
    assert_eq!(pol_v["dry_run"], true);
    assert_eq!(pol_v["applied"], false);
    assert!(
        pol_v["cli_command"]
            .as_str()
            .unwrap()
            .contains("kctl gcp secrets update-policy -p p1 db-pass")
    );
    assert!(pol_v["cli_command"].as_str().unwrap().ends_with("--apply"));
    assert_eq!(pol_v["plan"]["changes"][0]["disposition"], "will_change");

    // 4e. plan_secret_mutation MUST reject add_version
    let add_ver = exec
        .execute(&call(
            "plan_secret_mutation",
            json!({"action": "add_version", "project": "p1", "secret_id": "db-pass"}),
        ))
        .await;
    assert!(
        add_ver
            .output
            .contains("add_version is forbidden in kctl-ai")
    );

    // Never stage proposals and NEVER issue any non-GET write or :access request!
    assert!(exec.take_proposals().is_empty());
    let requests = server.received_requests().await.unwrap_or_default();
    assert!(!requests.is_empty());
    assert!(
        requests.iter().all(|r| r.method.as_str() == "GET"),
        "expected 0 write requests, got: {:?}",
        requests
            .iter()
            .map(|r| (r.method.as_str(), r.url.path()))
            .collect::<Vec<_>>()
    );
    assert!(
        requests.iter().all(|r| !r.url.path().contains(":access")),
        "kctl-ai must never call :access on Secret Manager"
    );
}

#[tokio::test]
async fn storage_tools_multi_scope_list_audit_preview_and_dry_run_harden() {
    let _guard = ENV_LOCK.lock().await;
    let server = MockServer::start().await;
    let base = server.uri();

    unsafe {
        std::env::set_var("KCTL_STORAGE_ENDPOINT", format!("{base}/gcs"));
    }

    // Multi-scope buckets: p1 (insecure bucket), p2 (hardened bucket), p3 (403 non-fatal warning)
    Mock::given(method("GET"))
        .and(path("/gcs/storage/v1/b"))
        .and(wiremock::matchers::query_param("project", "p1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                {
                    "name": "p1-public-data",
                    "location": "US",
                    "storageClass": "STANDARD",
                    "timeCreated": "2026-01-01T00:00:00Z",
                    "iamConfiguration": {
                        "publicAccessPrevention": "inherited",
                        "uniformBucketLevelAccess": { "enabled": false }
                    },
                    "versioning": { "enabled": false },
                    "labels": { "env": "dev" }
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/gcs/storage/v1/b"))
        .and(wiremock::matchers::query_param("project", "p2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                {
                    "name": "p2-locked-archive",
                    "location": "EU",
                    "storageClass": "ARCHIVE",
                    "timeCreated": "2026-02-01T00:00:00Z",
                    "iamConfiguration": {
                        "publicAccessPrevention": "enforced",
                        "uniformBucketLevelAccess": { "enabled": true }
                    },
                    "versioning": { "enabled": true },
                    "encryption": {
                        "defaultKmsKeyName": "projects/p2/locations/eu/keyRings/kr/cryptoKeys/k1"
                    }
                }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/gcs/storage/v1/b"))
        .and(wiremock::matchers::query_param("project", "p3"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": { "code": 403, "message": "Access Denied" }
        })))
        .mount(&server)
        .await;

    // Paginated objects inside p1-public-data
    Mock::given(method("GET"))
        .and(path("/gcs/storage/v1/b/p1-public-data/o"))
        .and(wiremock::matchers::query_param("prefix", "logs/"))
        .and(wiremock::matchers::query_param("maxResults", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "prefixes": ["logs/2026/"],
            "items": [
                {
                    "name": "logs/app.log",
                    "size": "128",
                    "updated": "2026-03-01T10:00:00Z",
                    "contentType": "text/plain",
                    "storageClass": "STANDARD",
                    "generation": "1",
                    "etag": "etag-1"
                }
            ],
            "nextPageToken": "tok-page-2"
        })))
        .mount(&server)
        .await;

    // Text object preview containing embedded credentials (must be redacted!)
    Mock::given(method("GET"))
        .and(path("/gcs/storage/v1/b/p1-public-data/o/logs%2Fapp.log"))
        .and(wiremock::matchers::query_param("alt", "media"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-type", "text/plain")
                .insert_header("content-range", "bytes 0-99/512")
                .set_body_string(
                    "line1 ok
Authorization: Bearer ya29.a0AfBcD1234567890
aws_key=AKIAIOSFODNN7EXAMPLE
",
                ),
        )
        .mount(&server)
        .await;

    // Binary object preview (must NOT return raw bytes)
    Mock::given(method("GET"))
        .and(path("/gcs/storage/v1/b/p1-public-data/o/bin%2Fdump.bin"))
        .and(wiremock::matchers::query_param("alt", "media"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-type", "application/octet-stream")
                .insert_header("content-range", "bytes 0-15/1024")
                .set_body_bytes(vec![0x00, 0x01, 0x02, 0xFF, 0x00, 0x42, 0x00, 0x99]),
        )
        .mount(&server)
        .await;

    // Bucket GET for plan_storage_harden
    Mock::given(method("GET"))
        .and(path("/gcs/storage/v1/b/p1-public-data"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "p1-public-data",
            "location": "US",
            "storageClass": "STANDARD",
            "timeCreated": "2026-01-01T00:00:00Z",
            "iamConfiguration": {
                "publicAccessPrevention": "inherited",
                "uniformBucketLevelAccess": { "enabled": false }
            },
            "versioning": { "enabled": false }
        })))
        .mount(&server)
        .await;

    let exec = GcpTools::with_context(client().await, AgentContext::default());

    // 1a. Multi-scope list_storage (buckets + posture + non-fatal 403 warning)
    let list_res = exec
        .execute(&call(
            "list_storage",
            json!({"projects": ["p1", "p2", "p3"]}),
        ))
        .await;
    assert!(!list_res.blocked);
    let list_v: Value = serde_json::from_str(&list_res.output).unwrap();
    assert_eq!(list_v["total_buckets"], 2);
    assert_eq!(list_v["warnings"].as_array().unwrap().len(), 1);
    let buckets = list_v["buckets"].as_array().unwrap();
    let p1_b = buckets
        .iter()
        .find(|b| b["name"] == "p1-public-data")
        .unwrap();
    assert_eq!(p1_b["project"], "p1");
    assert_eq!(p1_b["public_access_prevention"], "inherited");
    assert_eq!(p1_b["uniform_bucket_level_access"], false);
    assert_eq!(p1_b["versioning_enabled"], false);
    assert_eq!(p1_b["finding_count"], 4);

    let p2_b = buckets
        .iter()
        .find(|b| b["name"] == "p2-locked-archive")
        .unwrap();
    assert_eq!(p2_b["public_access_prevention"], "enforced");
    assert_eq!(p2_b["uniform_bucket_level_access"], true);
    assert_eq!(p2_b["versioning_enabled"], true);
    assert_eq!(p2_b["finding_count"], 0);

    // 1b. Paginated list_storage (objects inside bucket)
    let page_res = exec
        .execute(&call(
            "list_storage",
            json!({
                "bucket": "p1-public-data",
                "prefix": "logs/",
                "max_results": 2
            }),
        ))
        .await;
    assert!(!page_res.blocked);
    let page_v: Value = serde_json::from_str(&page_res.output).unwrap();
    assert_eq!(page_v["bucket"], "p1-public-data");
    assert_eq!(page_v["prefixes"], json!(["logs/2026/"]));
    assert_eq!(page_v["next_page_token"], "tok-page-2");
    assert_eq!(page_v["truncated"], true);
    assert_eq!(page_v["total_objects"], 1);
    assert_eq!(page_v["objects"][0]["name"], "logs/app.log");

    // 2. audit_storage across multi-scope
    let audit_res = exec
        .execute(&call(
            "audit_storage",
            json!({"projects": ["p1", "p2", "p3"], "min_severity": "info"}),
        ))
        .await;
    assert!(!audit_res.blocked);
    let audit_v: Value = serde_json::from_str(&audit_res.output).unwrap();
    assert_eq!(audit_v["scanned_count"], 2);
    assert_eq!(audit_v["with_findings_count"], 1);
    assert_eq!(audit_v["warnings"].as_array().unwrap().len(), 1);
    assert_eq!(audit_v["severity_counts"]["high"], 1);
    assert_eq!(audit_v["severity_counts"]["medium"], 1);
    assert_eq!(audit_v["severity_counts"]["low"], 1);
    assert_eq!(audit_v["severity_counts"]["info"], 1);
    let codes: Vec<&str> = audit_v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert_eq!(
        codes,
        vec![
            "STORAGE_PUBLIC_ACCESS_NOT_ENFORCED",
            "STORAGE_UNIFORM_ACCESS_DISABLED",
            "STORAGE_VERSIONING_DISABLED",
            "STORAGE_NO_CMEK",
        ]
    );

    // 3a. preview_storage text object MUST redact embedded credentials/tokens
    let prev_txt = exec
        .execute(&call(
            "preview_storage",
            json!({
                "bucket": "p1-public-data",
                "object": "logs/app.log",
                "max_bytes": 999999
            }),
        ))
        .await;
    assert!(!prev_txt.blocked);
    let prev_txt_v: Value = serde_json::from_str(&prev_txt.output).unwrap();
    assert_eq!(prev_txt_v["is_binary"], false);
    assert_eq!(prev_txt_v["redacted"], true);
    assert_eq!(prev_txt_v["total_size"], 512);
    assert_eq!(prev_txt_v["truncated"], true);
    let body = prev_txt_v["preview"].as_str().unwrap();
    assert!(body.contains("line1 ok"));
    assert!(body.contains("[REDACTED]"));
    assert!(!body.contains("ya29.a0AfBcD1234567890"));
    assert!(!body.contains("AKIAIOSFODNN7EXAMPLE"));

    // 3b. preview_storage binary object MUST omit raw bytes
    let prev_bin = exec
        .execute(&call(
            "preview_storage",
            json!({
                "bucket": "p1-public-data",
                "object": "bin/dump.bin"
            }),
        ))
        .await;
    assert!(!prev_bin.blocked);
    let prev_bin_v: Value = serde_json::from_str(&prev_bin.output).unwrap();
    assert_eq!(prev_bin_v["is_binary"], true);
    assert!(prev_bin_v.get("preview").is_none());
    assert!(prev_bin_v["note"].as_str().unwrap().contains("binary"));
    assert_eq!(prev_bin_v["total_size"], 1024);

    // 4a. plan_storage_harden rejects empty hardening spec
    let empty_plan = exec
        .execute(&call(
            "plan_storage_harden",
            json!({"bucket": "p1-public-data"}),
        ))
        .await;
    assert!(
        empty_plan
            .output
            .contains("requires at least one hardening field")
    );

    // 4b. plan_storage_harden computes dry-run diff, never applies, never stages
    let harden_res = exec
        .execute(&call(
            "plan_storage_harden",
            json!({
                "bucket": "p1-public-data",
                "project": "p1",
                "enforce_public_access_prevention": true,
                "enable_uniform_access": true,
                "enable_versioning": true,
                "kms_key_name": "projects/p1/locations/us/keyRings/kr/cryptoKeys/k1"
            }),
        ))
        .await;
    assert!(harden_res.blocked, "plan_storage_harden must be blocked");
    let harden_v: Value = serde_json::from_str(&harden_res.output).unwrap();
    assert_eq!(harden_v["dry_run"], true);
    assert_eq!(harden_v["applied"], false);
    assert_eq!(harden_v["staged"], false);
    assert_eq!(harden_v["bucket"], "p1-public-data");
    let cli_cmd = harden_v["cli_command"].as_str().unwrap();
    assert!(cli_cmd.contains("kctl gcp storage harden p1-public-data"));
    assert!(cli_cmd.contains("--enforce-public-access-prevention"));
    assert!(cli_cmd.contains("--enable-uniform-access"));
    assert!(cli_cmd.contains("--enable-versioning"));
    assert!(cli_cmd.contains("--kms-key projects/p1/locations/us/keyRings/kr/cryptoKeys/k1"));
    assert!(cli_cmd.ends_with("--apply"));
    assert_eq!(harden_v["plan"]["changes"][0]["disposition"], "will_change");
    assert_eq!(
        harden_v["plan"]["changes"][0]["fields"]
            .as_array()
            .unwrap()
            .len(),
        4
    );

    // Never stage proposals and NEVER issue any PATCH/PUT/POST/DELETE write request!
    assert!(exec.take_proposals().is_empty());
    let requests = server.received_requests().await.unwrap_or_default();
    assert!(!requests.is_empty());
    assert!(
        requests.iter().all(|r| r.method.as_str() == "GET"),
        "expected 0 write requests, got: {:?}",
        requests
            .iter()
            .map(|r| (r.method.as_str(), r.url.path()))
            .collect::<Vec<_>>()
    );
}
