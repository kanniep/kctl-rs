//! CAI streaming client tests: params, quota header, pagination, error propagation.

use std::sync::Arc;

use futures::{StreamExt, TryStreamExt};
use kctl_core::scope::CaiScope;
use kctl_gcp::cai::{CaiSearchOpts, search_resources_stream_at};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client(quota: Option<&str>) -> GcpClient {
    GcpClient::new(
        Arc::new(TokenProvider::static_token("t")),
        quota.map(str::to_string),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn search_sends_readmask_types_query_pagesize_and_quota_header() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/folders/100:searchAllResources"))
        .and(query_param("readMask", "*"))
        .and(query_param("pageSize", "500"))
        .and(query_param("assetTypes", "run.googleapis.com/Service"))
        .and(query_param("query", "labels.env=pro"))
        .and(header("x-goog-user-project", "ops-alpha"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": []})))
        .expect(1)
        .mount(&server)
        .await;
    let opts = CaiSearchOpts {
        asset_types: vec!["run.googleapis.com/Service".into()],
        query: Some("labels.env=pro".into()),
        page_size: None,
    };
    let pages: Vec<_> = search_resources_stream_at(
        &client(Some("ops-alpha")).await,
        &server.uri(),
        &CaiScope::Folder("100".into()),
        &opts,
    )
    .try_collect()
    .await
    .unwrap();
    assert_eq!(pages.len(), 1);
}

#[tokio::test]
async fn search_streams_pages_and_stops_early() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{"name": "//x/projects/p/a"}], "nextPageToken": "t1"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .and(query_param("pageToken", "t1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{"name": "//x/projects/p/b"}]
        })))
        .mount(&server)
        .await;

    let c = client(None).await;
    let scope = CaiScope::Organization("1".into());
    let opts = CaiSearchOpts::default();
    // take(1): exactly one HTTP request despite two available pages.
    let first: Vec<_> = search_resources_stream_at(&c, &server.uri(), &scope, &opts)
        .take(1)
        .collect()
        .await;
    assert_eq!(first.len(), 1);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    // Full consumption: both pages.
    let all: Vec<_> = search_resources_stream_at(&c, &server.uri(), &scope, &opts)
        .try_collect::<Vec<_>>()
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn search_error_yields_once_then_stops() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/p:searchAllResources"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "Cloud Asset API has not been used in project p before or it is disabled.", "status": "PERMISSION_DENIED"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let items: Vec<_> = search_resources_stream_at(
        &client(None).await,
        &server.uri(),
        &CaiScope::Project("p".into()),
        &CaiSearchOpts::default(),
    )
    .collect()
    .await;
    assert_eq!(items.len(), 1);
    let err = items[0].as_ref().unwrap_err();
    assert!(err.is_api_disabled(), "{err}");
}
