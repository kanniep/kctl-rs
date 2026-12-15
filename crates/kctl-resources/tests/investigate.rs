//! Investigation engine gates: error signature/grouping, correlated fetch, and
//! graceful degradation (no Error Reporting -> log grouping; no tracing -> flag).

use std::sync::Arc;

use kctl_gcp::logging::LogEntry;
use kctl_gcp::{GcpClient, TokenProvider};
use kctl_resources::cloudrun::parse_run_service;
use kctl_resources::investigate::{
    GroupSource, InvestigateBases, error_signature, group_error_logs, investigate,
};
use kctl_resources::observability::{ObsTarget, Range, target_from_run};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

fn target() -> ObsTarget {
    let r = parse_run_service(
        "app-pro",
        &json!({
            "name": "projects/app-pro/locations/asia-southeast1/services/api",
            "template": {"scaling": {"minInstanceCount": 1}}
        }),
    );
    target_from_run(&r)
}

fn bases(server: &MockServer) -> InvestigateBases {
    InvestigateBases {
        monitoring: format!("{}/mon", server.uri()),
        errorreporting: format!("{}/er", server.uri()),
        trace: format!("{}/trace", server.uri()),
        logging: format!("{}/log", server.uri()),
    }
}

fn entry(sev: &str, msg: &str, ts: &str, svc: &str) -> LogEntry {
    let mut labels = std::collections::BTreeMap::new();
    labels.insert("service_name".to_string(), svc.to_string());
    LogEntry {
        timestamp: ts.to_string(),
        severity: sev.to_string(),
        message: msg.to_string(),
        log_name: "l".into(),
        resource_type: "cloud_run_revision".into(),
        resource_labels: labels,
    }
}

#[test]
fn signature_collapses_volatile_tokens() {
    assert_eq!(
        error_signature("failed 123 times"),
        error_signature("failed 4567 times")
    );
    assert_eq!(error_signature("Connection  refused"), "connection refused");
    assert_ne!(error_signature("timeout"), error_signature("oom"));
}

#[test]
fn groups_error_logs_by_count_desc() {
    let entries = vec![
        entry(
            "ERROR",
            "db connection failed 1",
            "2023-11-14T22:13:20Z",
            "api",
        ),
        entry(
            "ERROR",
            "db connection failed 2",
            "2023-11-14T22:12:20Z",
            "api",
        ),
        entry(
            "CRITICAL",
            "db connection failed 3",
            "2023-11-14T22:11:20Z",
            "worker",
        ),
        entry("ERROR", "null pointer", "2023-11-14T22:10:20Z", "api"),
        entry("INFO", "all good", "2023-11-14T22:09:20Z", "api"),
    ];
    let groups = group_error_logs(&entries);
    assert_eq!(groups.len(), 2); // INFO excluded; 3 similar collapse to 1
    assert_eq!(groups[0].count, 3);
    assert_eq!(groups[0].source, GroupSource::Logs);
    assert!(groups[0].services.contains(&"api".to_string()));
    assert!(groups[0].services.contains(&"worker".to_string()));
    assert_eq!(groups[0].first_seen, "2023-11-14T22:11:20Z");
    assert_eq!(groups[0].last_seen, "2023-11-14T22:13:20Z");
    assert_eq!(groups[1].count, 1);
}

#[tokio::test]
async fn investigate_correlates_alerts_errors_traces() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": [
            {"name": "alerts/1", "state": "OPEN", "policyName": "policies/high-latency",
             "conditionName": "latency > 1s", "startTime": "2023-11-14T22:00:00Z",
             "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}}
        ]})))
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/er/projects/app-pro/groupStats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"errorGroupStats": [
            {"group": {"groupId": "g1", "name": "db connection failed"}, "count": 42,
             "firstSeenTime": "2023-11-14T21:00:00Z", "lastSeenTime": "2023-11-14T22:13:20Z",
             "affectedServices": [{"service": "api"}],
             "timedCounts": [{"count": 10, "startTime": "a", "endTime": "b"}, {"count": 32, "startTime": "b", "endTime": "c"}]}
        ]}))).mount(&server).await;
    Mock::given(method("GET")).and(path("/trace/projects/app-pro/traces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": [
            {"traceId": "abc123", "spans": [
                {"spanId": "1", "name": "/api", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:22Z"}
            ]}
        ]}))).mount(&server).await;
    let now = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let inv = investigate(
        &client().await,
        &bases(&server),
        &target(),
        Range::H1,
        now,
        Some("api"),
        Some(1000),
    )
    .await
    .unwrap();
    assert_eq!(inv.alerts.len(), 1);
    assert_eq!(inv.alerts[0].state, "OPEN");
    assert!(inv.error_reporting_available);
    assert_eq!(inv.error_groups.len(), 1);
    assert_eq!(inv.error_groups[0].source, GroupSource::ErrorReporting);
    assert_eq!(inv.error_groups[0].count, 42);
    assert_eq!(inv.error_groups[0].trend, vec![10, 32]);
    assert!(inv.tracing_available);
    assert_eq!(inv.traces.len(), 1);
    assert_eq!(inv.traces[0].latency_ms, 2000.0);
}

#[tokio::test]
async fn investigate_falls_back_to_logs_without_error_reporting() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/er/projects/app-pro/groupStats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"errorGroupStats": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/log/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [
            {"timestamp": "2023-11-14T22:13:20Z", "severity": "ERROR", "textPayload": "boom 1",
             "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}},
            {"timestamp": "2023-11-14T22:12:20Z", "severity": "ERROR", "textPayload": "boom 2",
             "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}}
        ]})))
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/trace/projects/app-pro/traces"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({"error": {"message": "Cloud Trace API has not been used before or it is disabled.", "status": "PERMISSION_DENIED"}}))).mount(&server).await;
    let now = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let inv = investigate(
        &client().await,
        &bases(&server),
        &target(),
        Range::H1,
        now,
        Some("api"),
        None,
    )
    .await
    .unwrap();
    assert!(!inv.error_reporting_available);
    assert_eq!(inv.error_groups.len(), 1);
    assert_eq!(inv.error_groups[0].source, GroupSource::Logs);
    assert_eq!(inv.error_groups[0].count, 2);
    assert!(!inv.tracing_available); // disabled API -> graceful, not fatal
    assert!(inv.traces.is_empty());
}
