use std::sync::Arc;

use kctl_gcp::secrets::{
    SecretPayload, SecretVersionState, access_secret_version, add_secret_version, base64_decode,
    base64_encode, create_secret, destroy_version, disable_version, enable_version, get_secret,
    get_version, list_secrets, list_versions, patch_secret, secretmanager_api_base,
};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::json;
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn test_client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("demo-token")), None)
        .await
        .expect("build GcpClient")
        .with_retry_delays(vec![])
}

#[test]
fn default_api_base_is_google_endpoint() {
    if std::env::var("KCTL_SECRETMANAGER_ENDPOINT").is_err() {
        assert_eq!(
            secretmanager_api_base(),
            "https://secretmanager.googleapis.com"
        );
    }
}

#[tokio::test]
async fn list_secrets_paginates_and_parses_metadata() {
    let server = MockServer::start().await;
    let client = test_client().await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets"))
        .and(query_param("pageSize", "200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [
                {
                    "name": "projects/111111/secrets/demo-db-pass",
                    "createTime": "2026-01-01T00:00:00Z",
                    "labels": { "env": "prod" },
                    "replication": {
                        "automatic": {
                            "customerManagedEncryption": {
                                "kmsKeyName": "projects/demo-kms/locations/global/keyRings/kr/cryptoKeys/k1"
                            }
                        }
                    },
                    "expireTime": "2027-01-01T00:00:00Z",
                    "rotation": {
                        "rotationPeriod": "2592000s",
                        "nextRotationTime": "2026-03-01T00:00:00Z"
                    },
                    "etag": "\"e1\"",
                    "versionAliases": { "live": "2" }
                }
            ],
            "nextPageToken": "page-2"
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets"))
        .and(query_param("pageToken", "page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [
                {
                    "name": "projects/111111/secrets/demo-webhook",
                    "replication": {
                        "userManaged": {
                            "replicas": [
                                { "location": "us-central1" },
                                { "location": "europe-west1" }
                            ]
                        }
                    },
                    "ttl": "604800s"
                }
            ]
        })))
        .mount(&server)
        .await;

    let secrets = list_secrets(&client, &server.uri(), "demo-proj")
        .await
        .unwrap();
    assert_eq!(secrets.len(), 2);

    assert_eq!(secrets[0].project, "demo-proj");
    assert_eq!(secrets[0].secret_id, "demo-db-pass");
    assert_eq!(secrets[0].replication_summary, "automatic (CMEK)");
    assert_eq!(secrets[0].cmek_keys.len(), 1);
    assert_eq!(
        secrets[0].labels.get("env").map(String::as_str),
        Some("prod")
    );
    assert_eq!(
        secrets[0].version_aliases.get("live").map(String::as_str),
        Some("2")
    );

    assert_eq!(secrets[1].secret_id, "demo-webhook");
    assert_eq!(
        secrets[1].replication_summary,
        "user-managed (us-central1, europe-west1)"
    );
    assert!(secrets[1].cmek_keys.is_empty());
    assert_eq!(secrets[1].ttl.as_deref(), Some("604800s"));
}

#[tokio::test]
async fn get_create_patch_secret_roundtrip() {
    let server = MockServer::start().await;
    let client = test_client().await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-app"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-app",
            "replication": { "automatic": {} },
            "etag": "\"tag-1\""
        })))
        .mount(&server)
        .await;

    let got = get_secret(&client, &server.uri(), "demo-proj", "demo-app")
        .await
        .unwrap();
    assert_eq!(got.secret_id, "demo-app");
    assert_eq!(got.replication_summary, "automatic");

    let create_body = json!({
        "replication": { "automatic": {} },
        "labels": { "tier": "backend" }
    });
    Mock::given(method("POST"))
        .and(path("/v1/projects/demo-proj/secrets"))
        .and(query_param("secretId", "demo-created"))
        .and(body_json(&create_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-created",
            "replication": { "automatic": {} },
            "labels": { "tier": "backend" }
        })))
        .mount(&server)
        .await;

    let created = create_secret(
        &client,
        &server.uri(),
        "demo-proj",
        "demo-created",
        &create_body,
    )
    .await
    .unwrap();
    assert_eq!(created.secret_id, "demo-created");
    assert_eq!(
        created.labels.get("tier").map(String::as_str),
        Some("backend")
    );

    let patch_body = json!({
        "labels": { "tier": "core" },
        "expireTime": "2027-06-01T00:00:00Z"
    });
    Mock::given(method("PATCH"))
        .and(path("/v1/projects/demo-proj/secrets/demo-created"))
        .and(query_param("updateMask", "labels,expire_time"))
        .and(body_json(&patch_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-created",
            "replication": { "automatic": {} },
            "labels": { "tier": "core" },
            "expireTime": "2027-06-01T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let patched = patch_secret(
        &client,
        &server.uri(),
        "demo-proj",
        "demo-created",
        "labels,expire_time",
        &patch_body,
    )
    .await
    .unwrap();
    assert_eq!(patched.labels.get("tier").map(String::as_str), Some("core"));
    assert_eq!(patched.expire_time.as_deref(), Some("2027-06-01T00:00:00Z"));
}

#[tokio::test]
async fn versions_list_get_state_transitions_add_and_access() {
    let server = MockServer::start().await;
    let client = test_client().await;

    // Paginated list_versions
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-key/versions"))
        .and(query_param("pageSize", "200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                {
                    "name": "projects/demo-proj/secrets/demo-key/versions/2",
                    "state": "ENABLED",
                    "createTime": "2026-02-01T00:00:00Z",
                    "etag": "\"v2\"",
                    "replicationStatus": { "automatic": {} }
                }
            ],
            "nextPageToken": "v-next"
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-key/versions"))
        .and(query_param("pageToken", "v-next"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                {
                    "name": "projects/demo-proj/secrets/demo-key/versions/1",
                    "state": "DESTROYED",
                    "destroyTime": "2026-01-15T00:00:00Z"
                }
            ]
        })))
        .mount(&server)
        .await;

    let versions = list_versions(&client, &server.uri(), "demo-proj", "demo-key")
        .await
        .unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].version_id, "2");
    assert_eq!(versions[0].state, SecretVersionState::Enabled);
    assert_eq!(versions[0].replication_status.as_deref(), Some("automatic"));
    assert_eq!(versions[1].version_id, "1");
    assert_eq!(versions[1].state, SecretVersionState::Destroyed);

    // get_version
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-proj/secrets/demo-key/versions/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-key/versions/2",
            "state": "ENABLED",
            "etag": "\"v2\""
        })))
        .mount(&server)
        .await;

    let v2 = get_version(&client, &server.uri(), "demo-proj", "demo-key", "2")
        .await
        .unwrap();
    assert_eq!(v2.version_id, "2");
    assert_eq!(v2.state, SecretVersionState::Enabled);

    // add_secret_version (binary + UTF-8 bytes)
    let raw_payload: Vec<u8> = b"demo-payload-\x00\xff-end".to_vec();
    let b64_payload = base64_encode(&raw_payload);
    assert_eq!(base64_decode(&b64_payload).unwrap(), raw_payload);

    Mock::given(method("POST"))
        .and(path("/v1/projects/demo-proj/secrets/demo-key:addVersion"))
        .and(body_json(json!({
            "payload": { "data": b64_payload }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-key/versions/3",
            "state": "ENABLED"
        })))
        .mount(&server)
        .await;

    let added = add_secret_version(
        &client,
        &server.uri(),
        "demo-proj",
        "demo-key",
        &raw_payload,
    )
    .await
    .unwrap();
    assert_eq!(added.version_id, "3");
    assert_eq!(added.state, SecretVersionState::Enabled);

    // disable_version with etag
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-key/versions/2:disable",
        ))
        .and(body_json(json!({ "etag": "\"v2\"" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-key/versions/2",
            "state": "DISABLED"
        })))
        .mount(&server)
        .await;

    let disabled = disable_version(
        &client,
        &server.uri(),
        "demo-proj",
        "demo-key",
        "2",
        Some("\"v2\""),
    )
    .await
    .unwrap();
    assert_eq!(disabled.state, SecretVersionState::Disabled);

    // enable_version without etag
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-key/versions/2:enable",
        ))
        .and(body_json(json!({})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-key/versions/2",
            "state": "ENABLED"
        })))
        .mount(&server)
        .await;

    let enabled = enable_version(&client, &server.uri(), "demo-proj", "demo-key", "2", None)
        .await
        .unwrap();
    assert_eq!(enabled.state, SecretVersionState::Enabled);

    // destroy_version with etag
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-key/versions/2:destroy",
        ))
        .and(body_json(json!({ "etag": "\"v2\"" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-key/versions/2",
            "state": "DESTROYED"
        })))
        .mount(&server)
        .await;

    let destroyed = destroy_version(
        &client,
        &server.uri(),
        "demo-proj",
        "demo-key",
        "2",
        Some("\"v2\""),
    )
    .await
    .unwrap();
    assert_eq!(destroyed.state, SecretVersionState::Destroyed);

    // access_secret_version returns SecretPayload with redacted Debug
    let expected_secret = b"demo-top-secret-credential-42";
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-key/versions/3:access",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-key/versions/3",
            "payload": {
                "data": base64_encode(expected_secret)
            }
        })))
        .mount(&server)
        .await;

    let accessed: SecretPayload =
        access_secret_version(&client, &server.uri(), "demo-proj", "demo-key", "3")
            .await
            .unwrap();
    assert_eq!(accessed.as_bytes(), expected_secret);
    assert_eq!(format!("{accessed:?}"), "[REDACTED]");
    assert!(!format!("{accessed:?}").contains("demo-top-secret"));
    assert_eq!(accessed.utf8_lossy(), "demo-top-secret-credential-42");

    // Empty payload (proto3 omits data field)
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-key/versions/4:access",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-key/versions/4",
            "payload": {}
        })))
        .mount(&server)
        .await;
    let empty = access_secret_version(&client, &server.uri(), "demo-proj", "demo-key", "4")
        .await
        .unwrap();
    assert!(empty.is_empty());

    // Invalid base64 error must never leak raw data string
    let bad_secret_marker = "!!!NOT_VALID_BASE64_SECRET_MARKER!!!";
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-proj/secrets/demo-key/versions/5:access",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/demo-proj/secrets/demo-key/versions/5",
            "payload": { "data": bad_secret_marker }
        })))
        .mount(&server)
        .await;
    let err = access_secret_version(&client, &server.uri(), "demo-proj", "demo-key", "5")
        .await
        .unwrap_err();
    assert!(!err.message.contains(bad_secret_marker));
}
