//! GcpClient transport contract tests (wiremock): pagination, streaming laziness,
//! quota header, retry/backoff with RetryInfo, single 401 replay, no 4xx retry,
//! error mapping.

use std::sync::Arc;
use std::time::Duration;

use futures::{StreamExt, TryStreamExt};
use kctl_gcp::{GcpClient, RequestOpts, TokenProvider};
use reqwest::Method;
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client(quota: Option<&str>) -> GcpClient {
    GcpClient::new(
        Arc::new(TokenProvider::static_token("test-token")),
        quota.map(str::to_string),
    )
    .await
    .unwrap()
    .with_retry_delays(vec![Duration::from_millis(1); 4])
    .with_quota_delays(vec![Duration::from_millis(1); 4])
}

#[tokio::test]
async fn pagination_merges_pages_and_sends_page_size() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/things"))
        .and(query_param("pageSize", "200"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "things": [{"id": 1}], "nextPageToken": "t1"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/things"))
        .and(query_param("pageToken", "t1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "things": [{"id": 2}] })))
        .expect(1)
        .mount(&server)
        .await;

    let items = client(None)
        .await
        .list_all(
            &format!("{}/v1/things", server.uri()),
            "things",
            vec![],
            200,
            false,
        )
        .await
        .unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], 1);
    assert_eq!(items[1]["id"], 2);
}

#[tokio::test]
async fn iter_pages_is_lazy_and_streams_in_order() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/things"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "things": [{"id": 1}], "nextPageToken": "t1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/things"))
        .and(query_param("pageToken", "t1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "things": [{"id": 2}], "nextPageToken": "t2"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/things"))
        .and(query_param("pageToken", "t2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "things": [{"id": 3}] })))
        .mount(&server)
        .await;

    let c = client(None).await;
    let url = format!("{}/v1/things", server.uri());

    // take(1) must issue exactly ONE request — the stream is lazy.
    let first: Vec<_> = c
        .iter_pages(&url, "things", vec![], 1, false)
        .take(1)
        .collect()
        .await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].as_ref().unwrap()[0]["id"], 1);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    // Full consumption streams all three pages in order (3 more requests).
    let pages: Vec<Vec<serde_json::Value>> = c
        .iter_pages(&url, "things", vec![], 1, false)
        .try_collect()
        .await
        .unwrap();
    let ids: Vec<i64> = pages
        .iter()
        .flatten()
        .map(|v| v["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![1, 2, 3]);
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
}

#[tokio::test]
async fn iter_pages_yields_error_once_then_stops() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/things"))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(json!({"error": {"message": "bad"}})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(None).await;
    let items: Vec<_> = c
        .iter_pages(
            &format!("{}/v1/things", server.uri()),
            "things",
            vec![],
            10,
            false,
        )
        .collect()
        .await;
    assert_eq!(items.len(), 1);
    assert!(items[0].is_err());
}

#[tokio::test]
async fn quota_header_sent_when_configured() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/cai"))
        .and(header("x-goog-user-project", "ops-alpha"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    client(Some("ops-alpha"))
        .await
        .request(
            Method::GET,
            &format!("{}/cai", server.uri()),
            RequestOpts::default().with_quota(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn quota_project_denied_disables_header_and_replays_once() {
    let server = MockServer::start().await;
    // First call with x-goog-user-project gets 403 USER_PROJECT_DENIED (typical for SAs).
    Mock::given(method("GET"))
        .and(path("/v3/projects:search"))
        .and(header("x-goog-user-project", "ops-alpha"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {
                "code": 403,
                "message": "Caller does not have required permission to use project ops-alpha.",
                "status": "PERMISSION_DENIED"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Replay without x-goog-user-project succeeds, and subsequent calls omit the header.
    Mock::given(method("GET"))
        .and(path("/v3/projects:search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"projects": []})))
        .expect(2)
        .mount(&server)
        .await;

    let c = client(Some("ops-alpha")).await;
    let url = format!("{}/v3/projects:search", server.uri());
    let first = c
        .request(Method::GET, &url, RequestOpts::default())
        .await
        .unwrap();
    assert_eq!(first["projects"], json!([]));
    assert!(c.quota_project().is_none());

    // Second request goes straight through without hitting the 403 mock.
    let second = c
        .request(Method::GET, &url, RequestOpts::default())
        .await
        .unwrap();
    assert_eq!(second["projects"], json!([]));
}

#[tokio::test]
async fn retries_429_honoring_retry_info() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/flaky"))
        .respond_with(ResponseTemplate::new(429).set_body_json(json!({
            "error": {
                "message": "Rate limited",
                "status": "RESOURCE_EXHAUSTED",
                "details": [{"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "0.01s"}]
            }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/flaky"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .expect(1)
        .mount(&server)
        .await;

    let out = client(None)
        .await
        .request(
            Method::GET,
            &format!("{}/flaky", server.uri()),
            RequestOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn does_not_retry_400() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/bad"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(json!({"error": {"message": "Invalid argument"}})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let err = client(None)
        .await
        .request(
            Method::GET,
            &format!("{}/bad", server.uri()),
            RequestOpts::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, 400);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn unauthorized_replayed_exactly_once() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/expired"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"error": {"message": "Invalid Credentials"}})),
        )
        .expect(2)
        .mount(&server)
        .await;
    let err = client(None)
        .await
        .request(
            Method::GET,
            &format!("{}/expired", server.uri()),
            RequestOpts::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, 401);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn error_messages_keep_evaluator_substrings() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/denied"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "Permission denied on resource", "status": "PERMISSION_DENIED"}
        })))
        .mount(&server)
        .await;
    let err = client(None)
        .await
        .request(
            Method::GET,
            &format!("{}/denied", server.uri()),
            RequestOpts::default(),
        )
        .await
        .unwrap_err();
    assert!(
        err.message.contains("does not have permission"),
        "{}",
        err.message
    );
    assert!(err.is_permission_denied());
}

#[tokio::test]
async fn json_body_and_params_are_sent() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/v1/instance"))
        .and(query_param("updateMask", "maintenancePolicy"))
        .and(wiremock::matchers::body_json(
            json!({"maintenancePolicy": {"x": 1}}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/op1"})))
        .expect(1)
        .mount(&server)
        .await;
    let out = client(None)
        .await
        .request(
            Method::PATCH,
            &format!("{}/v1/instance", server.uri()),
            RequestOpts::default()
                .with_param("updateMask", "maintenancePolicy")
                .with_body(json!({"maintenancePolicy": {"x": 1}})),
        )
        .await
        .unwrap();
    assert_eq!(out["name"], "operations/op1");
}
