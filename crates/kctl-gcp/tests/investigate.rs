//! Investigation transport gates: trace waterfall + latency sort, Error Reporting
//! groupStats fields, Monitoring alerts normalization.

use std::sync::Arc;

use kctl_gcp::errorreporting::list_group_stats;
use kctl_gcp::monitoring::list_alerts;
use kctl_gcp::trace::{get_trace, list_traces};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

#[tokio::test]
async fn trace_waterfall_sorted_with_status() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/projects/p/traces/tid"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "traceId": "tid",
            "spans": [
                {"spanId": "2", "parentSpanId": "1", "name": "db", "startTime": "2023-11-14T22:13:21Z", "endTime": "2023-11-14T22:13:22Z", "labels": {"/http/status_code": "500"}},
                {"spanId": "1", "name": "/api", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:23Z", "labels": {}}
            ]
        }))).expect(1).mount(&server).await;
    let detail = get_trace(&client().await, &server.uri(), "p", "tid")
        .await
        .unwrap();
    assert_eq!(detail.spans.len(), 2);
    assert_eq!(detail.spans[0].span_id, "1"); // sorted by start
    assert_eq!(detail.spans[1].status_code.as_deref(), Some("500"));
    assert_eq!(detail.spans[1].parent_span_id, "1");
}

#[tokio::test]
async fn traces_sorted_by_latency_desc() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/projects/p/traces"))
        .and(query_param("view", "ROOTSPAN"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": [
            {"traceId": "fast", "spans": [{"spanId": "1", "name": "a", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:20.100Z"}]},
            {"traceId": "slow", "spans": [{"spanId": "1", "name": "b", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:25Z"}]}
        ]}))).mount(&server).await;
    let traces = list_traces(
        &client().await,
        &server.uri(),
        "p",
        "latency:1s",
        "2023-11-14T21:13:20Z",
        "2023-11-14T22:13:20Z",
        20,
    )
    .await
    .unwrap();
    assert_eq!(traces[0].trace_id, "slow");
    assert_eq!(traces[0].latency_ms, 5000.0);
}

#[tokio::test]
async fn group_stats_fields() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/projects/p/groupStats"))
        .and(query_param("order", "COUNT_DESC"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"errorGroupStats": [
                {"group": {"groupId": "g1", "name": "panic"}, "count": 7,
                 "firstSeenTime": "f", "lastSeenTime": "l",
                 "affectedServices": [{"service": "api"}, {"service": "worker"}],
                 "timedCounts": [{"count": 3, "startTime": "a", "endTime": "b"}]}
            ]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let groups = list_group_stats(
        &client().await,
        &server.uri(),
        "p",
        Some("api"),
        "3600s",
        20,
    )
    .await
    .unwrap();
    assert_eq!(groups[0].group_id, "g1");
    assert_eq!(groups[0].count, 7);
    assert_eq!(groups[0].affected_services, vec!["api", "worker"]);
    assert_eq!(groups[0].timed_counts[0].count, 3);
}

#[tokio::test]
async fn alerts_open_filter() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/projects/p/alerts"))
        .and(query_param("filter", "state=\"OPEN\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": [
            {"name": "alerts/1", "state": "OPEN", "policyName": "policies/p", "conditionName": "cond",
             "startTime": "s", "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}}
        ]}))).expect(1).mount(&server).await;
    let alerts = list_alerts(&client().await, &server.uri(), "p", Some("OPEN"), 50)
        .await
        .unwrap();
    assert_eq!(alerts[0].state, "OPEN");
    assert_eq!(alerts[0].policy_name, "policies/p");
    assert_eq!(
        alerts[0]
            .resource_labels
            .get("service_name")
            .map(String::as_str),
        Some("api")
    );
}
