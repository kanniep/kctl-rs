//! End-to-end Secret Manager CLI tests (assert_cmd + wiremock):
//! list (JSON/CSV/filters/profile default scope), inspect, versions, audit,
//! access (masked default, --fingerprint-only, --reveal --raw, --reveal --json),
//! add-version (--file / --stdin dry-run hides plaintext + --apply),
//! disable / enable / destroy / set-policy dry-run & --apply, and --readonly.

use assert_cmd::Command;
use kctl_gcp::secrets::{SecretPayload, base64_encode};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn kctl(server: &MockServer, tmp: &tempfile::TempDir) -> Command {
    let mut cmd = Command::cargo_bin("kctl").unwrap();
    cmd.env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CRM_V3_ENDPOINT", server.uri())
        .env("KCTL_SECRETMANAGER_ENDPOINT", server.uri());
    cmd
}

async fn mount_project(server: &MockServer, project_id: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/v3/projects/{project_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projectId": project_id,
            "projectNumber": "111111",
            "name": format!("projects/{project_id}"),
            "displayName": project_id,
            "state": "ACTIVE",
            "parent": "organizations/111111"
        })))
        .mount(server)
        .await;
}

fn secret_db_pass_json() -> Value {
    json!({
        "name": "projects/111111/secrets/demo-db-pass",
        "createTime": "2026-01-01T00:00:00Z",
        "labels": { "env": "prod", "tier": "core" },
        "replication": {
            "automatic": {
                "customerManagedEncryption": {
                    "kmsKeyName": "projects/demo-kms/locations/global/keyRings/kr/cryptoKeys/k1"
                }
            }
        },
        "expireTime": "2028-06-01T00:00:00Z",
        "rotation": {
            "rotationPeriod": "2592000s",
            "nextRotationTime": "2026-05-01T00:00:00Z"
        },
        "etag": "\"etag-s1\""
    })
}

fn secret_api_key_json() -> Value {
    json!({
        "name": "projects/111111/secrets/demo-api-key",
        "createTime": "2026-01-10T00:00:00Z",
        "labels": { "env": "dev" },
        "replication": { "automatic": {} },
        "etag": "\"etag-s2\""
    })
}

#[tokio::test]
async fn secrets_list_json_csv_and_filters_never_call_access() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_project(&server, "demo-alpha").await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-alpha/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [secret_db_pass_json(), secret_api_key_json()]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                {
                    "name": "projects/111111/secrets/demo-db-pass/versions/2",
                    "state": "ENABLED",
                    "createTime": "2026-02-01T00:00:00Z",
                    "etag": "\"v2\""
                },
                {
                    "name": "projects/111111/secrets/demo-db-pass/versions/1",
                    "state": "DISABLED",
                    "createTime": "2026-01-01T00:00:00Z",
                    "etag": "\"v1\""
                }
            ]
        })))
        .mount(&server)
        .await;

    // 1. Metadata-only list --json
    let out = kctl(&server, &tmp)
        .args(["gcp", "secrets", "list", "-p", "demo-alpha", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("valid JSON stdout");
    assert_eq!(val["count"], 2);
    assert_eq!(val["items"].as_array().unwrap().len(), 2);

    // Verify metadata-only list did not fetch versions or :access.
    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| !r.url.path().ends_with(":access")));
    assert!(reqs.iter().all(|r| !r.url.path().ends_with("/versions")));

    // 2. Filtered list with --name, --label, --with-versions, --json
    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "list",
            "-p",
            "demo-alpha",
            "--name",
            "db-pass",
            "--label",
            "env=prod",
            "--with-versions",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("valid JSON stdout");
    assert_eq!(val["count"], 1);
    assert_eq!(val["items"][0]["secret"]["secret_id"], "demo-db-pass");
    assert_eq!(val["items"][0]["enabled_count"], 1);
    assert_eq!(val["items"][0]["disabled_count"], 1);

    // 3. CSV output
    let out = kctl(&server, &tmp)
        .args(["gcp", "secrets", "list", "-p", "demo-alpha", "--csv"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let csv = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert!(lines[0].starts_with("project,secret_id,replication,cmek,"));
    assert_eq!(lines.len(), 3);
    assert!(csv.contains("demo-alpha,demo-db-pass,"));
    assert!(csv.contains("demo-alpha,demo-api-key,"));

    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| !r.url.path().ends_with(":access")));
}

#[tokio::test]
async fn secrets_list_falls_back_to_profile_default_org_scope() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    // Configure an active profile with org_id = "111111".
    let cfg_dir = tmp.path().join("config");
    let profiles_dir = cfg_dir.join("profiles");
    std::fs::create_dir_all(&profiles_dir).unwrap();
    std::fs::write(
        cfg_dir.join("config.toml"),
        "[defaults]\nprofile = \"demo\"\n",
    )
    .unwrap();
    std::fs::write(
        profiles_dir.join("demo.toml"),
        "name = \"demo\"\norg_id = \"111111\"\n",
    )
    .unwrap();

    Mock::given(method("GET"))
        .and(path("/v3/folders"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "folders": [] })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{
                "projectId": "demo-alpha",
                "projectNumber": "111111",
                "name": "projects/demo-alpha",
                "displayName": "Demo Alpha",
                "state": "ACTIVE",
                "parent": "organizations/111111"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-alpha/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [secret_db_pass_json()]
        })))
        .mount(&server)
        .await;

    // No explicit scope flags: must resolve profile's default org_id.
    let out = kctl(&server, &tmp)
        .args(["gcp", "secrets", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("valid JSON stdout");
    assert_eq!(val["count"], 1);
    assert_eq!(val["items"][0]["secret"]["secret_id"], "demo-db-pass");
}

#[tokio::test]
async fn secrets_inspect_and_versions_never_call_access() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-alpha/secrets/demo-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(secret_api_key_json()))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-api-key/versions",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                {
                    "name": "projects/111111/secrets/demo-api-key/versions/3",
                    "state": "ENABLED",
                    "createTime": "2026-03-01T00:00:00Z",
                    "etag": "\"v3\""
                },
                {
                    "name": "projects/111111/secrets/demo-api-key/versions/2",
                    "state": "DISABLED",
                    "createTime": "2026-02-01T00:00:00Z",
                    "etag": "\"v2\""
                },
                {
                    "name": "projects/111111/secrets/demo-api-key/versions/1",
                    "state": "DESTROYED",
                    "createTime": "2026-01-01T00:00:00Z",
                    "destroyTime": "2026-02-15T00:00:00Z",
                    "etag": "\"v1\""
                }
            ]
        })))
        .mount(&server)
        .await;

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "inspect",
            "demo-api-key",
            "-p",
            "demo-alpha",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("inspect JSON");
    assert_eq!(val["secret"]["secret_id"], "demo-api-key");
    assert_eq!(val["counts"]["total"], 3);
    assert_eq!(val["counts"]["enabled"], 1);
    assert_eq!(val["counts"]["disabled"], 1);
    assert_eq!(val["counts"]["destroyed"], 1);
    assert!(!val["findings"].as_array().unwrap().is_empty());

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "versions",
            "demo-api-key",
            "-p",
            "demo-alpha",
            "--state",
            "disabled",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("versions JSON");
    assert_eq!(val["count"], 1);
    assert_eq!(val["versions"][0]["version_id"], "2");
    assert_eq!(val["versions"][0]["state"], "DISABLED");

    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| !r.url.path().ends_with(":access")));
}

#[tokio::test]
async fn secrets_audit_multi_scope_thresholds_and_min_severity() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_project(&server, "demo-alpha").await;
    mount_project(&server, "demo-beta").await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-alpha/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [secret_api_key_json()]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-api-key/versions",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                { "name": "projects/111111/secrets/demo-api-key/versions/3", "state": "ENABLED" },
                { "name": "projects/111111/secrets/demo-api-key/versions/2", "state": "ENABLED" },
                { "name": "projects/111111/secrets/demo-api-key/versions/1", "state": "ENABLED" }
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-beta/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [secret_db_pass_json()]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-beta/secrets/demo-db-pass/versions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [
                { "name": "projects/111111/secrets/demo-db-pass/versions/1", "state": "DISABLED" }
            ]
        })))
        .mount(&server)
        .await;

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "audit",
            "-p",
            "demo-alpha",
            "-p",
            "demo-beta",
            "--max-enabled",
            "2",
            "--expiry-warn-days",
            "14",
            "--min-severity",
            "medium",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let val: Value = serde_json::from_slice(&out.stdout).expect("audit JSON");
    assert_eq!(val["summary"]["projects"], 2);
    assert_eq!(val["summary"]["secrets_scanned"], 2);
    assert_eq!(val["summary"]["high"], 1);
    assert_eq!(val["summary"]["medium"], 1);
    assert_eq!(val["summary"]["low"], 0);
    assert_eq!(val["summary"]["info"], 0);

    let findings = val["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert!(
        findings
            .iter()
            .any(|f| f["project"] == "demo-beta" && f["code"] == "SECRET_NO_ENABLED_VERSIONS")
    );
    assert!(
        findings
            .iter()
            .any(|f| f["project"] == "demo-alpha" && f["code"] == "SECRET_VERSION_SPRAWL")
    );

    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| !r.url.path().ends_with(":access")));
}

#[tokio::test]
async fn secrets_access_security_invariants_masked_fingerprint_and_reveal() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let sentinel = "top-secret-sentinel-value-42";
    let expected_payload = SecretPayload::new(sentinel.as_bytes().to_vec());
    let expected_sha = expected_payload.sha256_hex();
    let expected_len = expected_payload.len();
    let encoded = base64_encode(sentinel.as_bytes());

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions/latest",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/2",
            "state": "ENABLED",
            "createTime": "2026-02-01T00:00:00Z"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions/latest:access",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/2",
            "payload": { "data": encoded }
        })))
        .mount(&server)
        .await;

    // 1. Default access without --reveal: NEVER prints plaintext and NEVER calls :access!
    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "access",
            "demo-db-pass",
            "-p",
            "demo-alpha",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains(sentinel));
    assert!(!stderr.contains(sentinel));
    assert!(stdout.contains("[MASKED"));

    let out_json = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "access",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_json.status.success());
    let val: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(val["revealed"], false);
    assert!(!String::from_utf8_lossy(&out_json.stdout).contains(sentinel));

    let reqs = server.received_requests().await.unwrap();
    assert!(
        reqs.iter().all(|r| !r.url.path().ends_with(":access")),
        "default access without --reveal must NOT call :access"
    );

    // 2. --raw without --reveal fails fast with non-zero exit
    let raw_no_reveal = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "access",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--raw",
        ])
        .output()
        .unwrap();
    assert!(!raw_no_reveal.status.success());

    // 3. --fingerprint-only computes SHA-256 + byte_len without ever printing plaintext
    let fp = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "access",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--fingerprint-only",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        fp.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&fp.stderr)
    );
    let fp_stdout = String::from_utf8_lossy(&fp.stdout);
    let fp_stderr = String::from_utf8_lossy(&fp.stderr);
    assert!(!fp_stdout.contains(sentinel));
    assert!(!fp_stderr.contains(sentinel));
    let fp_val: Value = serde_json::from_slice(&fp.stdout).unwrap();
    assert_eq!(fp_val["byte_len"], expected_len);
    assert_eq!(fp_val["sha256"], expected_sha);
    assert_eq!(fp_val["revealed"], false);

    // 4. --reveal --raw emits exact decoded bytes with no trailing newline or decoration
    let raw = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "access",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--reveal",
            "--raw",
        ])
        .output()
        .unwrap();
    assert!(
        raw.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&raw.stderr)
    );
    assert_eq!(raw.stdout, sentinel.as_bytes());

    // 5. --reveal --json emits structured payload + fingerprint
    let revealed_json = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "access",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--reveal",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(revealed_json.status.success());
    let rev_val: Value = serde_json::from_slice(&revealed_json.stdout).unwrap();
    assert_eq!(rev_val["project"], "demo-alpha");
    assert_eq!(rev_val["secret_id"], "demo-db-pass");
    assert_eq!(rev_val["version_id"], "latest");
    assert_eq!(rev_val["byte_len"], expected_len);
    assert_eq!(rev_val["sha256"], expected_sha);
    assert_eq!(rev_val["payload"], sentinel);
}

#[tokio::test]
async fn secrets_add_version_dry_run_hides_plaintext_and_apply_posts_payload() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let sentinel = "brand-new-secret-payload-999";
    let expected_sha = SecretPayload::new(sentinel.as_bytes().to_vec()).sha256_hex();
    let encoded = base64_encode(sentinel.as_bytes());

    let payload_file = tmp.path().join("payload.bin");
    std::fs::write(&payload_file, sentinel.as_bytes()).unwrap();

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-alpha/secrets/demo-db-pass"))
        .respond_with(ResponseTemplate::new(200).set_body_json(secret_db_pass_json()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass:addVersion",
        ))
        .and(body_json(json!({ "payload": { "data": encoded } })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/3",
            "state": "ENABLED",
            "createTime": "2026-04-01T00:00:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // 1. Dry-run from --file (human): ZERO writes, shows SHA-256 + byte len, NEVER echoes plaintext.
    let dry_human = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "add-version",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--file",
            payload_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dry_human.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_human.stderr)
    );
    let stdout = String::from_utf8_lossy(&dry_human.stdout);
    let stderr = String::from_utf8_lossy(&dry_human.stderr);
    assert!(
        !stdout.contains(sentinel),
        "dry-run stdout leaked plaintext"
    );
    assert!(
        !stderr.contains(sentinel),
        "dry-run stderr leaked plaintext"
    );
    assert!(stdout.contains(&format!("sha256:{expected_sha}")));
    assert!(stdout.contains(&format!("({} bytes)", sentinel.len())));

    // 2. Dry-run from --file (--json): pure JSON, ZERO writes, NEVER echoes plaintext.
    let dry_json = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "add-version",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--file",
            payload_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_json.status.success());
    let dry_json_str = String::from_utf8_lossy(&dry_json.stdout);
    assert!(!dry_json_str.contains(sentinel));
    let dry_val: Value = serde_json::from_slice(&dry_json.stdout).unwrap();
    assert_eq!(dry_val["dry_run"], true);

    // Ensure ZERO :addVersion POSTs happened during dry-runs.
    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| !r.url.path().ends_with(":addVersion")));

    // 3. Apply from --stdin: dispatches exact POST :addVersion and NEVER echoes plaintext.
    let applied = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "add-version",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--stdin",
            "--apply",
            "--json",
        ])
        .write_stdin(sentinel.as_bytes())
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied_str = String::from_utf8_lossy(&applied.stdout);
    assert!(!applied_str.contains(sentinel));
    let val: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(val["dry_run"], false);
    assert_eq!(val["counts"]["applied"], 1);
}

#[tokio::test]
async fn secrets_disable_enable_destroy_dry_run_and_apply() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions/2",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/2",
            "state": "ENABLED",
            "etag": "\"etag-v2\""
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions/1",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/1",
            "state": "DISABLED",
            "etag": "\"etag-v1\""
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions/2:disable",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/2",
            "state": "DISABLED"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions/1:enable",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/1",
            "state": "ENABLED"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions/2:destroy",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/2",
            "state": "DESTROYED"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // 1. Dry-run disable: 0 writes
    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "disable",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--version",
            "2",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["dry_run"], true);

    // 2. Dry-run destroy: emits explicit permanent/irreversible warning, 0 writes
    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "destroy",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--version",
            "2",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let destroy_out = String::from_utf8_lossy(&out.stdout);
    assert!(
        destroy_out.contains("PERMANENT") && destroy_out.contains("IRREVERSIBLE"),
        "expected permanent destruction warning, got: {destroy_out}"
    );

    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| r.method.as_str() == "GET"));

    // 3. Apply disable, enable (via --yes alias), and destroy
    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "disable",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--version",
            "2",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["counts"]["applied"], 1);

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "enable",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--version",
            "1",
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["counts"]["applied"], 1);

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "destroy",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--version",
            "2",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["counts"]["applied"], 1);
}

#[tokio::test]
async fn secrets_set_policy_dry_run_and_apply() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-alpha/secrets/demo-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(secret_api_key_json()))
        .mount(&server)
        .await;

    Mock::given(method("PATCH"))
        .and(path("/v1/projects/demo-alpha/secrets/demo-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-api-key",
            "labels": { "env": "dev", "owner": "platform" },
            "expireTime": "2028-01-01T00:00:00Z",
            "rotation": { "rotationPeriod": "2592000s" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Dry-run: 0 PATCH calls
    let dry = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "set-policy",
            "demo-api-key",
            "-p",
            "demo-alpha",
            "--expire-time",
            "2028-01-01T00:00:00Z",
            "--rotation-period",
            "2592000s",
            "--label",
            "owner=platform",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_val: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_val["dry_run"], true);
    let reqs = server.received_requests().await.unwrap();
    assert!(reqs.iter().all(|r| r.method.as_str() == "GET"));

    // Apply: 1 PATCH call
    let applied = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "set-policy",
            "demo-api-key",
            "-p",
            "demo-alpha",
            "--expire-time",
            "2028-01-01T00:00:00Z",
            "--rotation-period",
            "2592000s",
            "--label",
            "owner=platform",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let val: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(val["dry_run"], false);
    assert_eq!(val["counts"]["applied"], 1);
}

#[tokio::test]
async fn secrets_readonly_rejects_apply_with_zero_http_requests() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let payload_file = tmp.path().join("p.txt");
    std::fs::write(&payload_file, b"hello").unwrap();

    let cases: Vec<Vec<&str>> = vec![
        vec![
            "--readonly",
            "gcp",
            "secrets",
            "add-version",
            "s1",
            "-p",
            "demo-alpha",
            "--file",
            payload_file.to_str().unwrap(),
            "--apply",
        ],
        vec![
            "--readonly",
            "gcp",
            "secrets",
            "disable",
            "s1",
            "-p",
            "demo-alpha",
            "--version",
            "1",
            "--apply",
        ],
        vec![
            "--readonly",
            "gcp",
            "secrets",
            "enable",
            "s1",
            "-p",
            "demo-alpha",
            "--version",
            "1",
            "--yes",
        ],
        vec![
            "--readonly",
            "gcp",
            "secrets",
            "destroy",
            "s1",
            "-p",
            "demo-alpha",
            "--version",
            "1",
            "--apply",
        ],
        vec![
            "--readonly",
            "gcp",
            "secrets",
            "set-policy",
            "s1",
            "-p",
            "demo-alpha",
            "--clear-expire-time",
            "--apply",
        ],
    ];

    for args in cases {
        let out = kctl(&server, &tmp).args(&args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected --readonly to reject {args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("read-only"),
            "expected read-only error for {args:?}, got: {stderr}"
        );
    }

    // Also verify defaults.readonly = true in config.toml rejects --apply.
    let cfg_dir = tmp.path().join("config");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(cfg_dir.join("config.toml"), "[defaults]\nreadonly = true\n").unwrap();

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "disable",
            "s1",
            "-p",
            "demo-alpha",
            "--version",
            "1",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("read-only"));

    let reqs = server.received_requests().await.unwrap();
    assert!(
        reqs.is_empty(),
        "readonly rejections must make 0 HTTP calls"
    );
}

#[tokio::test]
async fn secrets_human_rendering_and_set_policy_clear_and_validation() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_project(&server, "demo-alpha").await;

    let sentinel = "human-reveal-value";
    let encoded = base64_encode(sentinel.as_bytes());

    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-alpha/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [secret_db_pass_json(), secret_api_key_json()]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects/demo-alpha/secrets/demo-db-pass"))
        .respond_with(ResponseTemplate::new(200).set_body_json(secret_db_pass_json()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "versions": [{
                "name": "projects/111111/secrets/demo-db-pass/versions/1",
                "state": "ENABLED",
                "createTime": "2026-01-01T00:00:00Z",
                "etag": "\"v1\""
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-api-key/versions",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "versions": [] })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/projects/demo-alpha/secrets/demo-db-pass/versions/1:access",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass/versions/1",
            "payload": { "data": encoded }
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/v1/projects/demo-alpha/secrets/demo-db-pass"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "projects/111111/secrets/demo-db-pass",
            "labels": { "tier": "core" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Human table renders for list, inspect, versions, audit, access --fingerprint-only, access --reveal.
    for args in [
        vec![
            "gcp",
            "secrets",
            "list",
            "-p",
            "demo-alpha",
            "--with-versions",
        ],
        vec![
            "gcp",
            "secrets",
            "inspect",
            "demo-db-pass",
            "-p",
            "demo-alpha",
        ],
        vec![
            "gcp",
            "secrets",
            "versions",
            "demo-db-pass",
            "-p",
            "demo-alpha",
        ],
        vec!["gcp", "secrets", "audit", "-p", "demo-alpha"],
        vec![
            "gcp",
            "secrets",
            "access",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--version",
            "1",
            "--fingerprint-only",
        ],
    ] {
        let out = kctl(&server, &tmp).args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "failed for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(sentinel));
    }

    // Human reveal includes decoded payload.
    let reveal_human = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "access",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--version",
            "1",
            "--reveal",
        ])
        .output()
        .unwrap();
    assert!(reveal_human.status.success());
    assert!(String::from_utf8_lossy(&reveal_human.stdout).contains(sentinel));

    // set-policy with no flags fails cleanly.
    let no_changes = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "set-policy",
            "demo-db-pass",
            "-p",
            "demo-alpha",
        ])
        .output()
        .unwrap();
    assert!(!no_changes.status.success());

    // set-policy with invalid RFC3339 fails cleanly.
    let bad_ts = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "set-policy",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--expire-time",
            "not-a-timestamp",
        ])
        .output()
        .unwrap();
    assert!(!bad_ts.status.success());

    // set-policy clear flags + remove-label apply (human output).
    let cleared = kctl(&server, &tmp)
        .args([
            "gcp",
            "secrets",
            "set-policy",
            "demo-db-pass",
            "-p",
            "demo-alpha",
            "--clear-expire-time",
            "--clear-rotation-period",
            "--remove-label",
            "env",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(
        cleared.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cleared.stderr)
    );
    assert!(String::from_utf8_lossy(&cleared.stdout).contains("applied"));
}
