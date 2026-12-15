//! Monitoring/Logging transport gates: point-value parsing (double/int64/
//! distribution), chronological ordering, pagination, and log entry normalization.

use std::sync::Arc;

use kctl_gcp::logging::{list_entries, logging_api_base};
use kctl_gcp::monitoring::{TimeSeriesQuery, monitoring_api_base, query_time_series};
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
async fn time_series_point_values_and_order() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/projects/p/timeSeries"))
        .and(query_param("view", "FULL"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"timeSeries": [
            {"metric": {"type": "m"}, "resource": {"type": "r"},
             "points": [
                {"interval": {"endTime": "2023-11-14T22:13:20Z"}, "value": {"int64Value": "7"}},
                {"interval": {"endTime": "2023-11-14T22:12:20Z"}, "value": {"distributionValue": {"mean": 2.5}}}
             ]}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let q = TimeSeriesQuery {
        project: "p",
        filter: "metric.type=\"m\"",
        start: "2023-11-14T21:13:20Z",
        end: "2023-11-14T22:13:20Z",
        alignment_period: "60s",
        aligner: "ALIGN_MEAN",
        reducer: None,
    };
    let ts = query_time_series(&client().await, &server.uri(), &q)
        .await
        .unwrap();
    assert_eq!(ts.len(), 1);
    let pts = &ts[0].points;
    assert_eq!(pts.len(), 2);
    assert!(pts[0].time < pts[1].time);
    assert_eq!(pts[0].value, 2.5); // distribution mean
    assert_eq!(pts[1].value, 7.0); // int64 string
}

#[tokio::test]
async fn time_series_paginates() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/projects/p/timeSeries"))
        .and(query_param("pageToken", "tok2"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"timeSeries": [
                {"metric": {"type": "m"}, "resource": {"type": "r"}, "points": []}
            ]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/projects/p/timeSeries"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "timeSeries": [{"metric": {"type": "m"}, "resource": {"type": "r"}, "points": []}],
            "nextPageToken": "tok2"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let q = TimeSeriesQuery {
        project: "p",
        filter: "metric.type=\"m\"",
        start: "2023-11-14T21:13:20Z",
        end: "2023-11-14T22:13:20Z",
        alignment_period: "60s",
        aligner: "ALIGN_MEAN",
        reducer: None,
    };
    let ts = query_time_series(&client().await, &server.uri(), &q)
        .await
        .unwrap();
    assert_eq!(ts.len(), 2);
}

#[tokio::test]
async fn logging_entries_request_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [
            {"timestamp": "2023-11-14T22:13:20Z", "severity": "WARNING", "textPayload": "hi",
             "resource": {"type": "cloudsql_database", "labels": {"database_id": "p:i"}}}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let entries = list_entries(
        &client().await,
        &server.uri(),
        "p",
        "resource.type=\"cloudsql_database\"",
        "timestamp desc",
        25,
    )
    .await
    .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].severity, "WARNING");
    assert_eq!(entries[0].resource_type, "cloudsql_database");
    assert_eq!(
        entries[0]
            .resource_labels
            .get("database_id")
            .map(String::as_str),
        Some("p:i")
    );
}

#[test]
fn api_bases_env_override() {
    assert!(
        monitoring_api_base().contains("monitoring.googleapis.com")
            || std::env::var("KCTL_MONITORING_ENDPOINT").is_ok()
    );
    assert!(
        logging_api_base().contains("logging.googleapis.com")
            || std::env::var("KCTL_LOGGING_ENDPOINT").is_ok()
    );
}
