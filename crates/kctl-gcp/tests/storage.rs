//! Cloud Storage transport gates: bucket parsing & posture, paginated folder-aware
//! object listing, ranged preview (206/200/416), streaming download/upload, delete,
//! and bucket patch.

use std::sync::Arc;

use kctl_cloud::storage::{EncryptionKind, PublicAccessPrevention};
use kctl_gcp::storage::{
    delete_object, download_object, download_object_to_file, get_bucket_detailed, list_buckets,
    list_buckets_detailed, list_objects, list_objects_page, patch_bucket, preview_object,
    upload_object_from_file,
};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::json;
use tempfile::tempdir;
use wiremock::matchers::{body_json, body_string, header, method, path, query_param};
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
        .and(query_param("project", "demo-proj"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [
            {"name": "demo-b1", "location": "US", "storageClass": "STANDARD", "timeCreated": "2024-01-01T00:00:00Z"},
            {"name": "demo-b2", "location": "EU", "storageClass": "NEARLINE"}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let bs = list_buckets(&client().await, &server.uri(), "demo-proj")
        .await
        .unwrap();
    assert_eq!(bs.len(), 2);
    assert_eq!(bs[0].name, "demo-b1");
    assert_eq!(bs[0].storage_class, "STANDARD");
    assert_eq!(bs[1].location, "EU");
}

#[tokio::test]
async fn buckets_detailed_and_get_single_posture() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b"))
        .and(query_param("project", "demo-proj"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [{
            "name": "demo-logs",
            "location": "US",
            "storageClass": "STANDARD",
            "timeCreated": "2026-01-01T00:00:00Z",
            "iamConfiguration": {
                "uniformBucketLevelAccess": {"enabled": false},
                "publicAccessPrevention": "inherited"
            },
            "lifecycle": {"rule": [{"action": {"type": "Delete"}}]},
            "softDeletePolicy": {"retentionDurationSeconds": "604800"},
            "labels": {"env": "demo"}
        }]})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-logs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "demo-logs",
            "location": "US",
            "storageClass": "STANDARD",
            "iamConfiguration": {
                "uniformBucketLevelAccess": {"enabled": true},
                "publicAccessPrevention": "enforced"
            },
            "versioning": {"enabled": true},
            "encryption": {"defaultKmsKeyName": "projects/demo-proj/locations/us/keyRings/r/cryptoKeys/k"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let c = client().await;
    let listed = list_buckets_detailed(&c, &server.uri(), "demo-proj")
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].posture.public_access_prevention,
        PublicAccessPrevention::Inherited
    );
    assert_eq!(listed[0].posture.uniform_access, Some(false));
    assert_eq!(listed[0].posture.versioning_enabled, Some(false));
    assert_eq!(
        listed[0].posture.encryption_kind,
        EncryptionKind::CloudManaged
    );
    assert_eq!(listed[0].posture.lifecycle_rules, 1);
    assert_eq!(listed[0].posture.soft_delete_seconds, Some(604800));

    let one = get_bucket_detailed(&c, &server.uri(), "demo-logs")
        .await
        .unwrap();
    assert_eq!(
        one.posture.public_access_prevention,
        PublicAccessPrevention::Enforced
    );
    assert_eq!(one.posture.uniform_access, Some(true));
    assert_eq!(one.posture.versioning_enabled, Some(true));
    assert!(one.posture.encryption_kind.is_cmek());
}

#[tokio::test]
async fn objects_folder_aware_and_paginated() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-b1/o"))
        .and(query_param("delimiter", "/"))
        .and(query_param("maxResults", "1000"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "prefixes": ["logs/"],
            "items": [{"name": "readme.txt", "size": "12", "updated": "2024-01-01T00:00:00Z", "contentType": "text/plain"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-b1/o"))
        .and(query_param("delimiter", "/"))
        .and(query_param("maxResults", "2"))
        .and(query_param("prefix", "logs/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "prefixes": ["logs/2026/"],
            "items": [{"name": "logs/a.log", "size": "100", "updated": "2026-01-01T00:00:00Z", "contentType": "text/plain", "generation": "42"}],
            "nextPageToken": "tok-page-2"
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-b1/o"))
        .and(query_param("pageToken", "tok-page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"name": "logs/b.log", "size": "200", "updated": "2026-01-02T00:00:00Z", "contentType": "text/plain"}]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let c = client().await;
    let l = list_objects(&c, &server.uri(), "demo-b1", "")
        .await
        .unwrap();
    assert_eq!(l.prefixes, vec!["logs/"]);
    assert_eq!(l.objects[0].size, 12);

    let p1 = list_objects_page(&c, &server.uri(), "demo-b1", "logs/", None, 2)
        .await
        .unwrap();
    assert!(p1.truncated);
    assert_eq!(p1.next_page_token.as_deref(), Some("tok-page-2"));
    assert_eq!(p1.prefixes, vec!["logs/2026/"]);
    assert_eq!(p1.objects[0].generation.as_deref(), Some("42"));

    let p2 = list_objects_page(
        &c,
        &server.uri(),
        "demo-b1",
        "logs/",
        p1.next_page_token.as_deref(),
        2,
    )
    .await
    .unwrap();
    assert!(!p2.truncated);
    assert!(p2.next_page_token.is_none());
    assert_eq!(p2.objects[0].key, "logs/b.log");
}

#[tokio::test]
async fn download_media_bytes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-b1/o/readme.txt"))
        .and(query_param("alt", "media"))
        .respond_with(ResponseTemplate::new(200).set_body_string("hello world"))
        .expect(1)
        .mount(&server)
        .await;
    let bytes = download_object(&client().await, &server.uri(), "demo-b1", "readme.txt")
        .await
        .unwrap();
    assert_eq!(bytes, b"hello world");
}

#[tokio::test]
async fn preview_handles_206_200_and_416() {
    let server = MockServer::start().await;
    // 206 Partial Content
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-b1/o/big.log"))
        .and(query_param("alt", "media"))
        .and(header("range", "bytes=0-15"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-type", "text/plain")
                .insert_header("content-range", "bytes 0-15/1024")
                .set_body_string("0123456789abcdef"),
        )
        .expect(1)
        .mount(&server)
        .await;
    // 200 OK ignoring Range with larger payload — client must cap at max_bytes
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-b1/o/full.txt"))
        .and(query_param("alt", "media"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/plain")
                .set_body_string("abcdefghijklmnopqrstuvwxyz"),
        )
        .expect(1)
        .mount(&server)
        .await;
    // 416 Range Not Satisfiable (empty 0-byte object)
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-b1/o/empty.txt"))
        .and(query_param("alt", "media"))
        .respond_with(
            ResponseTemplate::new(416)
                .insert_header("content-type", "text/plain")
                .insert_header("content-range", "bytes */0"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let c = client().await;
    let p206 = preview_object(&c, &server.uri(), "demo-b1", "big.log", 16)
        .await
        .unwrap();
    assert_eq!(p206.bytes, b"0123456789abcdef");
    assert_eq!(p206.total_size, Some(1024));
    assert!(p206.truncated);
    assert!(!p206.is_binary);

    let p200 = preview_object(&c, &server.uri(), "demo-b1", "full.txt", 10)
        .await
        .unwrap();
    assert_eq!(p200.bytes, b"abcdefghij");
    assert!(p200.truncated);

    let p416 = preview_object(&c, &server.uri(), "demo-b1", "empty.txt", 64)
        .await
        .unwrap();
    assert!(p416.bytes.is_empty());
    assert_eq!(p416.total_size, Some(0));
    assert!(!p416.truncated);
}

#[tokio::test]
async fn streaming_download_upload_delete_and_patch() {
    let server = MockServer::start().await;
    let dir = tempdir().unwrap();

    // Streaming download
    let payload = "streaming-demo-payload-".repeat(200);
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-b1/o/archive%2Fdata.txt"))
        .and(query_param("alt", "media"))
        .respond_with(ResponseTemplate::new(200).set_body_string(payload.clone()))
        .expect(1)
        .mount(&server)
        .await;

    // Streaming upload
    Mock::given(method("POST"))
        .and(path("/upload/storage/v1/b/demo-b1/o"))
        .and(query_param("uploadType", "media"))
        .and(query_param("name", "uploads/note.txt"))
        .and(header("content-type", "text/plain"))
        .and(body_string("upload body content"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "uploads/note.txt",
            "size": "19",
            "updated": "2026-01-01T00:00:00Z",
            "contentType": "text/plain"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Delete with ifGenerationMatch
    Mock::given(method("DELETE"))
        .and(path("/storage/v1/b/demo-b1/o/uploads%2Fnote.txt"))
        .and(query_param("ifGenerationMatch", "12345"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    // Patch bucket hardening
    let patch_body = json!({
        "iamConfiguration": {
            "publicAccessPrevention": "enforced",
            "uniformBucketLevelAccess": {"enabled": true}
        },
        "versioning": {"enabled": true}
    });
    Mock::given(method("PATCH"))
        .and(path("/storage/v1/b/demo-b1"))
        .and(body_json(&patch_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "demo-b1",
            "location": "US",
            "storageClass": "STANDARD",
            "iamConfiguration": {
                "publicAccessPrevention": "enforced",
                "uniformBucketLevelAccess": {"enabled": true}
            },
            "versioning": {"enabled": true}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let c = client().await;
    let dest = dir.path().join("nested/data.txt");
    let n = download_object_to_file(&c, &server.uri(), "demo-b1", "archive/data.txt", &dest)
        .await
        .unwrap();
    assert_eq!(n, payload.len() as u64);
    assert_eq!(tokio::fs::read_to_string(&dest).await.unwrap(), payload);

    let src = dir.path().join("src.txt");
    tokio::fs::write(&src, "upload body content").await.unwrap();
    let uploaded = upload_object_from_file(
        &c,
        &server.uri(),
        "demo-b1",
        "uploads/note.txt",
        &src,
        Some("text/plain"),
    )
    .await
    .unwrap();
    assert_eq!(uploaded.name, "uploads/note.txt");
    assert_eq!(uploaded.size, 19);

    delete_object(
        &c,
        &server.uri(),
        "demo-b1",
        "uploads/note.txt",
        Some("12345"),
    )
    .await
    .unwrap();

    let hardened = patch_bucket(&c, &server.uri(), "demo-b1", &patch_body)
        .await
        .unwrap();
    assert_eq!(
        hardened.posture.public_access_prevention,
        PublicAccessPrevention::Enforced
    );
    assert_eq!(hardened.posture.uniform_access, Some(true));
    assert_eq!(hardened.posture.versioning_enabled, Some(true));
}
