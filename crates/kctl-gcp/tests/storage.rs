//! Cloud Storage transport gates: bucket parsing, folder-aware object listing,
//! and media download.

use std::sync::Arc;

use kctl_gcp::storage::{download_object, list_buckets, list_objects};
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
async fn buckets_parse_and_list() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b"))
        .and(query_param("project", "p"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [
            {"name": "b1", "location": "US", "storageClass": "STANDARD", "timeCreated": "2024-01-01T00:00:00Z"},
            {"name": "b2", "location": "EU", "storageClass": "NEARLINE"}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let bs = list_buckets(&client().await, &server.uri(), "p")
        .await
        .unwrap();
    assert_eq!(bs.len(), 2);
    assert_eq!(bs[0].name, "b1");
    assert_eq!(bs[0].storage_class, "STANDARD");
    assert_eq!(bs[1].location, "EU");
}

#[tokio::test]
async fn objects_folder_aware() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/b1/o"))
        .and(query_param("delimiter", "/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "prefixes": ["logs/"],
            "items": [{"name": "readme.txt", "size": "12", "updated": "2024-01-01T00:00:00Z", "contentType": "text/plain"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let l = list_objects(&client().await, &server.uri(), "b1", "")
        .await
        .unwrap();
    assert_eq!(l.prefixes, vec!["logs/"]);
    assert_eq!(l.objects.len(), 1);
    assert_eq!(l.objects[0].name, "readme.txt");
    assert_eq!(l.objects[0].size, 12);
}

#[tokio::test]
async fn download_media_bytes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/b1/o/readme.txt"))
        .and(query_param("alt", "media"))
        .respond_with(ResponseTemplate::new(200).set_body_string("hello world"))
        .expect(1)
        .mount(&server)
        .await;
    let bytes = download_object(&client().await, &server.uri(), "b1", "readme.txt")
        .await
        .unwrap();
    assert_eq!(bytes, b"hello world");
}
