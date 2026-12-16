//! Observability engine wiremock gates: target/filter construction, curated
//! metric sets, range math, and Monitoring/Logging fetch + normalization.

use std::sync::Arc;

use kctl_gcp::{GcpClient, TokenProvider};
use kctl_resources::cloudrun::parse_run_service;
use kctl_resources::maintenance::{
    parse_alloydb_cluster, parse_redis_instance, parse_sql_instance,
};
use kctl_resources::observability::{
    self, ObsService, Range, fetch_logs, fetch_metrics, log_filter, metric_set, target_from_ma,
    target_from_run,
};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

fn run_target() -> observability::ObsTarget {
    let r = parse_run_service(
        "app-pro",
        &json!({
            "name": "projects/app-pro/locations/asia-southeast1/services/api",
            "template": {"scaling": {"minInstanceCount": 1}}
        }),
    );
    target_from_run(&r)
}

#[test]
fn run_target_resource_filter() {
    let t = run_target();
    assert_eq!(t.resource_type, "cloud_run_revision");
    assert_eq!(t.service, ObsService::Run);
    let f = t.resource_filter();
    assert!(f.contains("resource.type=\"cloud_run_revision\""));
    assert!(f.contains("resource.labels.service_name=\"api\""));
    assert!(f.contains("resource.labels.location=\"asia-southeast1\""));
}

#[test]
fn ma_targets_resource_filters() {
    let sql = parse_sql_instance(
        "app-pro",
        &json!({"name": "ledger", "region": "asia-southeast1"}),
    );
    let t = target_from_ma(&sql);
    assert_eq!(t.resource_type, "cloudsql_database");
    assert!(
        t.resource_filter()
            .contains("resource.labels.database_id=\"app-pro:ledger\"")
    );
    let redis = parse_redis_instance(
        "app-pro",
        &json!({"name": "projects/app-pro/locations/asia-southeast1/instances/cache"}),
    );
    let t = target_from_ma(&redis);
    assert_eq!(t.resource_type, "redis_instance");
    assert!(
        t.resource_filter()
            .contains("resource.labels.instance_id=\"cache\"")
    );
    let alloy = parse_alloydb_cluster(
        "app-pro",
        &json!({"name": "projects/app-pro/locations/asia-southeast1/clusters/cl1"}),
        &[],
    );
    let t = target_from_ma(&alloy);
    assert_eq!(t.resource_type, "alloydb_instance");
    assert!(
        t.resource_filter()
            .contains("resource.labels.cluster_id=\"cl1\"")
    );
}

#[test]
fn metric_sets_curated() {
    assert!(metric_set(ObsService::Run).len() >= 4);
    assert!(metric_set(ObsService::Sql).len() >= 3);
    assert!(metric_set(ObsService::Redis).len() >= 3);
    assert!(metric_set(ObsService::AlloyDb).len() >= 3);
    assert!(
        metric_set(ObsService::Run)
            .iter()
            .any(|m| m.metric_type == "run.googleapis.com/request_count")
    );
}

#[test]
fn range_math_and_cycle() {
    assert_eq!(Range::parse("1h").unwrap(), Range::H1);
    assert_eq!(Range::parse("24h").unwrap(), Range::D1);
    assert_eq!(Range::parse("7d").unwrap(), Range::D7);
    assert!(Range::parse("bogus").is_err());
    assert_eq!(Range::H1.seconds(), 3600);
    assert_eq!(Range::D7.alignment(), "3600s");
    assert_eq!(Range::H1.next(), Range::H6);
    assert_eq!(Range::D7.next(), Range::D30);
    assert_eq!(Range::D30.next(), Range::H1);
    assert_eq!(Range::H1.prev(), Range::D30);
    assert_eq!(Range::D30.prev(), Range::D7);
    assert_eq!(Range::D30.seconds(), 2_592_000);
    assert_eq!(Range::parse("30d").unwrap(), Range::D30);
}

#[test]
fn log_filter_severity_and_text() {
    let t = run_target();
    let f = log_filter(&t, Some("error"), Some("boom"));
    assert!(f.contains("severity>=ERROR"));
    assert!(f.contains("AND \"boom\""));
    assert!(log_filter(&t, None, None).starts_with("resource.type="));
}

#[tokio::test]
async fn fetch_metrics_normalizes_chronological() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/projects/app-pro/timeSeries"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"timeSeries": [
            {"metric": {"type": "run.googleapis.com/request_count"},
             "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}},
             "points": [
                {"interval": {"endTime": "2023-11-14T22:13:20Z"}, "value": {"doubleValue": 5.0}},
                {"interval": {"endTime": "2023-11-14T22:12:20Z"}, "value": {"doubleValue": 3.0}}
             ]}
        ]})))
        .mount(&server)
        .await;
    let now = jiff::Timestamp::from_second(1_700_000_000).unwrap();
    let series = fetch_metrics(
        &client().await,
        &server.uri(),
        &run_target(),
        Range::H1,
        now,
    )
    .await
    .unwrap();
    assert_eq!(series.len(), metric_set(ObsService::Run).len());
    for s in &series {
        assert_eq!(s.current, Some(5.0));
        assert_eq!(s.points.len(), 2);
        assert!(s.points[0].time < s.points[1].time); // ascending
        assert_eq!(s.points[0].value, 3.0);
    }
}

#[tokio::test]
async fn fetch_logs_normalizes_entries() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [
            {"timestamp": "2023-11-14T22:13:20Z", "severity": "ERROR", "textPayload": "boom",
             "logName": "projects/app-pro/logs/run.googleapis.com%2Fstderr",
             "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}},
            {"timestamp": "2023-11-14T22:12:20Z", "severity": "INFO", "jsonPayload": {"msg": "ok"}}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let logs = fetch_logs(
        &client().await,
        &server.uri(),
        &run_target(),
        Some("ERROR"),
        None,
        50,
    )
    .await
    .unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].severity, "ERROR");
    assert_eq!(logs[0].message, "boom");
    assert_eq!(logs[1].message, "{\"msg\":\"ok\"}");
}
