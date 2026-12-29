//! End-to-end Object Storage CLI tests (assert_cmd + wiremock) for both
//! `kctl gcp storage` and `kctl aws s3`:
//! - Multi-scope bucket discovery (filters, JSON, CSV, partial 403 warning)
//! - Paginated folder-aware `ls`
//! - Bounded Range `preview` (text redaction, truncation, binary-safe default, `--raw`, `--json`)
//! - Streaming `cp` / `download` to local file
//! - Dry-run vs `--apply` / `--yes` for `upload`, `rm`/`delete`, and `harden` (including GCS `--kms-key`)
//! - Multi-scope posture `audit` (`--min-severity`, `--json`)
//! - `--readonly` flag and `defaults.readonly` config refusal

use assert_cmd::Command;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn kctl_gcp(server: &MockServer, tmp: &tempfile::TempDir) -> Command {
    let mut cmd = Command::cargo_bin("kctl").unwrap();
    cmd.env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CRM_V3_ENDPOINT", server.uri())
        .env("KCTL_STORAGE_ENDPOINT", server.uri());
    cmd
}

#[cfg(feature = "aws")]
fn kctl_aws(server: &MockServer, tmp: &tempfile::TempDir) -> Command {
    let mut cmd = Command::cargo_bin("kctl").unwrap();
    cmd.env("AWS_ACCESS_KEY_ID", "TESTACCESSKEYEXAMPLE")
        .env("AWS_SECRET_ACCESS_KEY", "test-secret-access-key-example")
        .env("AWS_REGION", "us-east-1")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .env("KCTL_AWS_S3_ENDPOINT", server.uri())
        .env("KCTL_AWS_ORGANIZATIONS_ENDPOINT", server.uri());
    cmd
}

async fn mount_gcp_project(server: &MockServer, project_id: &str) {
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

fn gcs_open_bucket_json(name: &str) -> Value {
    json!({
        "name": name,
        "location": "US",
        "storageClass": "STANDARD",
        "timeCreated": "2026-01-01T00:00:00Z",
        "iamConfiguration": {
            "publicAccessPrevention": "inherited",
            "uniformBucketLevelAccess": { "enabled": false }
        },
        "versioning": { "enabled": false }
    })
}

fn gcs_hardened_bucket_json(name: &str) -> Value {
    json!({
        "name": name,
        "location": "US-CENTRAL1",
        "storageClass": "NEARLINE",
        "timeCreated": "2026-01-02T00:00:00Z",
        "iamConfiguration": {
            "publicAccessPrevention": "enforced",
            "uniformBucketLevelAccess": { "enabled": true }
        },
        "versioning": { "enabled": true },
        "encryption": {
            "defaultKmsKeyName": "projects/demo-kms/locations/us-central1/keyRings/kr/cryptoKeys/k1"
        }
    })
}

// ===========================================================================
// GCP Cloud Storage E2E tests
// ===========================================================================

#[tokio::test]
async fn gcp_storage_buckets_multi_scope_filters_json_csv_and_partial_403() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_gcp_project(&server, "demo-alpha").await;
    mount_gcp_project(&server, "demo-beta").await;
    mount_gcp_project(&server, "demo-denied").await;

    Mock::given(method("GET"))
        .and(path("/storage/v1/b"))
        .and(query_param("project", "demo-alpha"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                gcs_open_bucket_json("alpha-public-logs"),
                gcs_hardened_bucket_json("alpha-vault-data")
            ]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/storage/v1/b"))
        .and(query_param("project", "demo-beta"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [gcs_hardened_bucket_json("beta-archive")]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/storage/v1/b"))
        .and(query_param("project", "demo-denied"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": { "code": 403, "message": "storage.buckets.list denied" }
        })))
        .mount(&server)
        .await;

    // 1. Multi-scope JSON with partial 403 warning
    let out = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "buckets",
            "-p",
            "demo-alpha",
            "-p",
            "demo-beta",
            "-p",
            "demo-denied",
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
    assert_eq!(val["count"], 3);
    assert_eq!(val["items"].as_array().unwrap().len(), 3);
    assert!(
        !val["warnings"].as_array().unwrap().is_empty(),
        "expected non-fatal warning for demo-denied"
    );

    // 2. Filters: --only-insecure --location US --storage-class STANDARD --name logs
    let out = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "buckets",
            "-p",
            "demo-alpha",
            "-p",
            "demo-beta",
            "--only-insecure",
            "--location",
            "us",
            "--storage-class",
            "standard",
            "--name",
            "logs",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["count"], 1);
    assert_eq!(val["items"][0]["bucket"]["name"], "alpha-public-logs");

    // 3. CSV output
    let out = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "buckets", "-p", "demo-alpha", "--csv"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let csv = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(
        lines[0],
        "project,bucket,location,storage_class,pap,uniform_access,versioning,encryption,findings,created_at"
    );
    assert_eq!(lines.len(), 3);
    assert!(csv.contains("alpha-public-logs"));
    assert!(csv.contains("alpha-vault-data"));
}

#[tokio::test]
async fn gcp_storage_ls_paginated_json_and_table() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-bucket/o"))
        .and(query_param("prefix", "logs/"))
        .and(query_param("delimiter", "/"))
        .and(query_param("maxResults", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "prefixes": ["logs/2026/"],
            "items": [{
                "name": "logs/app.log",
                "size": "1234",
                "updated": "2026-03-01T12:00:00Z",
                "contentType": "text/plain",
                "generation": "101"
            }],
            "nextPageToken": "tok-page-2"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-bucket/o"))
        .and(query_param("prefix", "logs/"))
        .and(query_param("pageToken", "tok-page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "name": "logs/app2.log",
                "size": "567",
                "updated": "2026-03-02T12:00:00Z",
                "contentType": "text/plain",
                "generation": "102"
            }]
        })))
        .mount(&server)
        .await;

    // Page 1 JSON
    let out = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "ls",
            "gs://demo-bucket",
            "--prefix",
            "logs/",
            "--max-results",
            "2",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["prefixes"], json!(["logs/2026/"]));
    assert_eq!(val["objects"][0]["key"], "logs/app.log");
    assert_eq!(val["next_page_token"], "tok-page-2");
    assert_eq!(val["truncated"], true);

    // Page 1 Table includes stderr pagination hint
    let out_tbl = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "ls",
            "demo-bucket",
            "--prefix",
            "logs/",
            "--max-results",
            "2",
        ])
        .output()
        .unwrap();
    assert!(out_tbl.status.success());
    let stderr = String::from_utf8_lossy(&out_tbl.stderr);
    assert!(stderr.contains("--page-token tok-page-2"));

    // Page 2 JSON
    let out2 = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "ls",
            "demo-bucket",
            "--prefix",
            "logs/",
            "--page-token",
            "tok-page-2",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let val2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(val2["objects"][0]["key"], "logs/app2.log");
    assert_eq!(val2["truncated"], false);
}

#[tokio::test]
async fn gcp_storage_preview_text_redacted_raw_and_binary_safe() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    // Text object containing a bearer token that must be redacted unless --raw
    let text_body = "header: Authorization: Bearer demo-secret-token-value\nstatus=ok\n";
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-bucket/o/app.conf"))
        .and(query_param("alt", "media"))
        .and(header("range", "bytes=0-127"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-type", "text/plain")
                .insert_header(
                    "content-range",
                    format!("bytes 0-{}/1024", text_body.len() - 1),
                )
                .set_body_string(text_body),
        )
        .mount(&server)
        .await;

    // Binary PNG header bytes
    let png_bytes: Vec<u8> = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
    ];
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-bucket/o/logo.png"))
        .and(query_param("alt", "media"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(png_bytes.clone()),
        )
        .mount(&server)
        .await;

    // 1. Text preview --json is redacted and marks truncated=true
    let out = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "preview",
            "demo-bucket",
            "app.conf",
            "--max-bytes",
            "128",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["is_binary"], false);
    assert_eq!(val["truncated"], true);
    assert_eq!(val["total_size"], 1024);
    let content = val["content"].as_str().unwrap();
    assert!(!content.contains("demo-secret-token-value"));
    assert!(content.contains("status=ok"));

    // 2. Binary preview default warns cleanly and does not dump raw PNG bytes
    let out_bin = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "preview", "demo-bucket", "logo.png"])
        .output()
        .unwrap();
    assert!(out_bin.status.success());
    assert!(!out_bin.stdout.starts_with(&[0x89, b'P', b'N', b'G']));
    let stdout_str = String::from_utf8(out_bin.stdout).unwrap();
    assert!(stdout_str.contains("Binary object"));
    assert!(String::from_utf8_lossy(&out_bin.stderr).contains("binary object detected"));

    // 3. Binary preview --json has is_binary=true and content=null
    let out_bin_json = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "preview",
            "demo-bucket",
            "logo.png",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_bin_json.status.success());
    let val_bin: Value = serde_json::from_slice(&out_bin_json.stdout).unwrap();
    assert_eq!(val_bin["is_binary"], true);
    assert!(val_bin["content"].is_null());

    // 4. Binary preview --raw writes exact raw bytes
    let out_raw = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "preview",
            "demo-bucket",
            "logo.png",
            "--raw",
        ])
        .output()
        .unwrap();
    assert!(out_raw.status.success());
    assert_eq!(out_raw.stdout, png_bytes);
}

#[tokio::test]
async fn gcp_storage_download_cp_streaming_to_file() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = b"streaming gcs download payload 0123456789".to_vec();

    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-bucket/o/exports%2Fdata.csv"))
        .and(query_param("alt", "media"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.clone()))
        .mount(&server)
        .await;

    let dest1 = tmp.path().join("nested").join("data.csv");
    let out = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "cp",
            "demo-bucket",
            "exports/data.csv",
            dest1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(tokio::fs::read(&dest1).await.unwrap(), payload);

    // Also test visible alias `download` with `--json`
    let dest2 = tmp.path().join("data2.csv");
    let out2 = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "download",
            "demo-bucket",
            "exports/data.csv",
            dest2.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let val: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(val["bytes"], payload.len() as u64);
    assert_eq!(tokio::fs::read(&dest2).await.unwrap(), payload);
}

#[tokio::test]
async fn gcp_storage_upload_dry_run_and_apply() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("upload.txt");
    tokio::fs::write(&src, b"hello gcs upload").await.unwrap();

    Mock::given(method("POST"))
        .and(path("/upload/storage/v1/b/demo-bucket/o"))
        .and(query_param("uploadType", "media"))
        .and(query_param("name", "incoming/upload.txt"))
        .and(header("content-type", "text/plain"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "incoming/upload.txt",
            "size": "16",
            "updated": "2026-03-01T00:00:00Z",
            "contentType": "text/plain"
        })))
        .mount(&server)
        .await;

    // 1. Dry-run by default: ZERO HTTP writes
    let dry = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "upload",
            src.to_str().unwrap(),
            "demo-bucket",
            "incoming/upload.txt",
            "--content-type",
            "text/plain",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_val: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_val["dry_run"], true);
    assert_eq!(dry_val["counts"]["will_change"], 1);
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "dry-run upload must send ZERO HTTP requests"
    );

    // 2. Apply via --yes alias
    let applied = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "upload",
            src.to_str().unwrap(),
            "demo-bucket",
            "incoming/upload.txt",
            "--content-type",
            "text/plain",
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied_val: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied_val["dry_run"], false);
    assert_eq!(applied_val["counts"]["applied"], 1);

    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].body, b"hello gcs upload");
}

#[tokio::test]
async fn gcp_storage_delete_rm_dry_run_and_apply_with_generation() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    Mock::given(method("DELETE"))
        .and(path("/storage/v1/b/demo-bucket/o/old%2Ffile.txt"))
        .and(query_param("ifGenerationMatch", "42"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    // 1. Dry-run `rm` sends ZERO HTTP requests
    let dry = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "rm",
            "demo-bucket",
            "old/file.txt",
            "--generation",
            "42",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_val: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_val["dry_run"], true);
    assert_eq!(dry_val["counts"]["will_change"], 1);
    assert!(server.received_requests().await.unwrap().is_empty());

    // 2. `delete` alias with `--apply`
    let applied = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "delete",
            "demo-bucket",
            "old/file.txt",
            "--generation",
            "42",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(applied.status.success());
    let applied_val: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied_val["dry_run"], false);
    assert_eq!(applied_val["counts"]["applied"], 1);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn gcp_storage_harden_dry_run_apply_and_kms_key() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let kms_key = "projects/demo-kms/locations/us/keyRings/kr/cryptoKeys/k1";

    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-open"))
        .respond_with(ResponseTemplate::new(200).set_body_json(gcs_open_bucket_json("demo-open")))
        .mount(&server)
        .await;

    Mock::given(method("PATCH"))
        .and(path("/storage/v1/b/demo-open"))
        .and(body_json(json!({
            "iamConfiguration": {
                "publicAccessPrevention": "enforced",
                "uniformBucketLevelAccess": { "enabled": true }
            },
            "versioning": { "enabled": true },
            "encryption": { "defaultKmsKeyName": kms_key }
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(gcs_hardened_bucket_json("demo-open")),
        )
        .mount(&server)
        .await;

    // 1. Dry-run with --kms-key: sends GET only, ZERO PATCH
    let dry = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "harden",
            "demo-open",
            "--project",
            "demo-alpha",
            "--enforce-pap",
            "--uniform-access",
            "--versioning",
            "--kms-key",
            kms_key,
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
    assert_eq!(dry_val["counts"]["will_change"], 1);
    let fields = dry_val["results"][0]["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 4);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method == wiremock::http::Method::GET)
    );

    // 2. Apply sends PATCH with all 4 hardening fields
    let applied = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "harden",
            "demo-open",
            "--project",
            "demo-alpha",
            "--enforce-pap",
            "--uniform-access",
            "--versioning",
            "--kms-key",
            kms_key,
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
    let applied_val: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied_val["dry_run"], false);
    assert_eq!(applied_val["counts"]["applied"], 1);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.method == wiremock::http::Method::PATCH)
    );

    // 3. Already-hardened bucket without --kms-key -> Unchanged, zero PATCH
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/demo-clean"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(gcs_hardened_bucket_json("demo-clean")),
        )
        .mount(&server)
        .await;
    let clean = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "harden",
            "demo-clean",
            "--enforce-pap",
            "--uniform-access",
            "--versioning",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(clean.status.success());
    let clean_val: Value = serde_json::from_slice(&clean.stdout).unwrap();
    assert_eq!(clean_val["counts"]["skipped"], 1);
}

#[tokio::test]
async fn gcp_storage_audit_min_severity_and_json() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_gcp_project(&server, "demo-alpha").await;

    Mock::given(method("GET"))
        .and(path("/storage/v1/b"))
        .and(query_param("project", "demo-alpha"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                gcs_open_bucket_json("alpha-open"),
                gcs_hardened_bucket_json("alpha-hardened")
            ]
        })))
        .mount(&server)
        .await;

    // All findings (min-severity=info)
    let all = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "audit", "-p", "demo-alpha", "--json"])
        .output()
        .unwrap();
    assert!(all.status.success());
    let all_val: Value = serde_json::from_slice(&all.stdout).unwrap();
    assert_eq!(all_val["buckets_scanned"], 2);
    assert_eq!(all_val["buckets_with_findings"], 1);
    assert!(all_val["finding_count"].as_u64().unwrap() >= 3);

    // Filtered (--min-severity high): only HIGH/CRITICAL findings
    let high = kctl_gcp(&server, &tmp)
        .args([
            "gcp",
            "storage",
            "audit",
            "-p",
            "demo-alpha",
            "--min-severity",
            "high",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(high.status.success());
    let high_val: Value = serde_json::from_slice(&high.stdout).unwrap();
    assert_eq!(high_val["min_severity"], "high");
    let findings = high_val["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(
        findings
            .iter()
            .all(|f| matches!(f["severity"].as_str(), Some("high" | "critical")))
    );
}

#[tokio::test]
async fn gcp_storage_readonly_flag_and_config_defaults_refuse_apply() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("f.txt");
    tokio::fs::write(&src, b"data").await.unwrap();

    // Global --readonly refuses --apply on upload, rm, and harden
    for args in [
        vec![
            "--readonly",
            "gcp",
            "storage",
            "upload",
            src.to_str().unwrap(),
            "demo-bucket",
            "f.txt",
            "--apply",
        ],
        vec![
            "--readonly",
            "gcp",
            "storage",
            "rm",
            "demo-bucket",
            "f.txt",
            "--apply",
        ],
        vec![
            "--readonly",
            "gcp",
            "storage",
            "harden",
            "demo-bucket",
            "--enforce-pap",
            "--apply",
        ],
    ] {
        let out = kctl_gcp(&server, &tmp).args(&args).output().unwrap();
        assert!(!out.status.success(), "expected failure for {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("read-only mode"), "stderr: {stderr}");
    }

    // Config defaults.readonly = true refuses --apply while allowing dry-run
    let cfg_dir = tmp.path().join("config");
    tokio::fs::create_dir_all(&cfg_dir).await.unwrap();
    tokio::fs::write(cfg_dir.join("config.toml"), "[defaults]\nreadonly = true\n")
        .await
        .unwrap();

    let refused = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "rm", "demo-bucket", "f.txt", "--apply"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("defaults.readonly"));

    let dry_ok = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "rm", "demo-bucket", "f.txt", "--json"])
        .output()
        .unwrap();
    assert!(dry_ok.status.success());
    assert!(server.received_requests().await.unwrap().is_empty());
}

// ===========================================================================
// AWS S3 E2E tests
// ===========================================================================

#[cfg(feature = "aws")]
async fn mount_s3_discovery_buckets(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket><Name>demo-open-s3</Name><CreationDate>2026-01-01T00:00:00Z</CreationDate></Bucket>
    <Bucket><Name>demo-locked-s3</Name><CreationDate>2026-01-02T00:00:00Z</CreationDate></Bucket>
  </Buckets>
</ListAllMyBucketsResult>"#,
        ))
        .mount(server)
        .await;

    // demo-open-s3: us-east-1, Disabled PAB (404), versioning off, CloudManaged encryption (404)
    Mock::given(method("GET"))
        .and(path("/demo-open-s3"))
        .and(query_param("location", ""))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#,
        ))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/demo-open-s3"))
        .and(query_param("publicAccessBlock", ""))
        .respond_with(ResponseTemplate::new(404).set_body_string(
            r#"<Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>not found</Message></Error>"#,
        ))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/demo-open-s3"))
        .and(query_param("versioning", ""))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#,
        ))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/demo-open-s3"))
        .and(query_param("encryption", ""))
        .respond_with(ResponseTemplate::new(404).set_body_string(
            r#"<Error><Code>ServerSideEncryptionConfigurationNotFoundError</Code><Message>not found</Message></Error>"#,
        ))
        .mount(server)
        .await;

    // demo-locked-s3: us-west-2, Enforced PAB, Enabled versioning, KMS encryption
    Mock::given(method("GET"))
        .and(path("/demo-locked-s3"))
        .and(query_param("location", ""))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-west-2</LocationConstraint>"#,
        ))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/demo-locked-s3"))
        .and(query_param("publicAccessBlock", ""))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<PublicAccessBlockConfiguration>
  <BlockPublicAcls>true</BlockPublicAcls>
  <IgnorePublicAcls>true</IgnorePublicAcls>
  <BlockPublicPolicy>true</BlockPublicPolicy>
  <RestrictPublicBuckets>true</RestrictPublicBuckets>
</PublicAccessBlockConfiguration>"#,
        ))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/demo-locked-s3"))
        .and(query_param("versioning", ""))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"#,
        ))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/demo-locked-s3"))
        .and(query_param("encryption", ""))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<ServerSideEncryptionConfiguration>
  <Rule>
    <ApplyServerSideEncryptionByDefault>
      <SSEAlgorithm>aws:kms</SSEAlgorithm>
      <KMSMasterKeyID>arn:aws:kms:us-west-2:111122223333:key/demo-key-1</KMSMasterKeyID>
    </ApplyServerSideEncryptionByDefault>
  </Rule>
</ServerSideEncryptionConfiguration>"#,
        ))
        .mount(server)
        .await;
}

#[cfg(feature = "aws")]
#[tokio::test]
async fn aws_s3_buckets_multi_scope_filters_json_csv() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_s3_discovery_buckets(&server).await;

    // 1. Multi-account JSON
    let out = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "buckets",
            "-a",
            "111122223333",
            "-r",
            "us-east-1",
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
    assert_eq!(val["provider"], "aws");
    assert_eq!(val["count"], 2);

    // 2. --only-insecure filter
    let insecure = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "buckets",
            "-a",
            "111122223333",
            "--only-insecure",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(insecure.status.success());
    let val_ins: Value = serde_json::from_slice(&insecure.stdout).unwrap();
    assert_eq!(val_ins["count"], 1);
    assert_eq!(val_ins["items"][0]["bucket"]["name"], "demo-open-s3");

    // 3. CSV output
    let csv_out = kctl_aws(&server, &tmp)
        .args(["aws", "s3", "buckets", "-a", "111122223333", "--csv"])
        .output()
        .unwrap();
    assert!(csv_out.status.success());
    let csv = String::from_utf8(csv_out.stdout).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(
        lines[0],
        "account,bucket,location,pap,versioning,encryption,findings,created_at"
    );
    assert_eq!(lines.len(), 3);
}

#[cfg(feature = "aws")]
#[tokio::test]
async fn aws_s3_ls_paginated_json_and_table() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    Mock::given(method("GET"))
        .and(path("/demo-s3-bucket"))
        .and(query_param("list-type", "2"))
        .and(query_param("delimiter", "/"))
        .and(query_param("prefix", "events/"))
        .and(query_param("max-keys", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>demo-s3-bucket</Name>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>s3-tok-2</NextContinuationToken>
  <CommonPrefixes><Prefix>events/2026/</Prefix></CommonPrefixes>
  <Contents>
    <Key>events/a.json</Key>
    <LastModified>2026-03-01T00:00:00Z</LastModified>
    <ETag>"etag-1"</ETag>
    <Size>256</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>
</ListBucketResult>"#,
        ))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/demo-s3-bucket"))
        .and(query_param("list-type", "2"))
        .and(query_param("continuation-token", "s3-tok-2"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>demo-s3-bucket</Name>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>events/b.json</Key>
    <LastModified>2026-03-02T00:00:00Z</LastModified>
    <Size>512</Size>
  </Contents>
</ListBucketResult>"#,
        ))
        .mount(&server)
        .await;

    let p1 = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "ls",
            "s3://demo-s3-bucket",
            "--prefix",
            "events/",
            "--max-keys",
            "2",
            "--region",
            "us-east-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        p1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&p1.stderr)
    );
    let v1: Value = serde_json::from_slice(&p1.stdout).unwrap();
    assert_eq!(v1["prefixes"], json!(["events/2026/"]));
    assert_eq!(v1["objects"][0]["key"], "events/a.json");
    assert_eq!(v1["next_page_token"], "s3-tok-2");
    assert_eq!(v1["truncated"], true);

    let p2 = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "ls",
            "demo-s3-bucket",
            "--prefix",
            "events/",
            "--continuation-token",
            "s3-tok-2",
            "--region",
            "us-east-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(p2.status.success());
    let v2: Value = serde_json::from_slice(&p2.stdout).unwrap();
    assert_eq!(v2["objects"][0]["key"], "events/b.json");
    assert_eq!(v2["truncated"], false);
}

#[cfg(feature = "aws")]
#[tokio::test]
async fn aws_s3_preview_text_and_binary_safe() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    let text_body = "token: Bearer s3-demo-secret-val\nline=2\n";
    Mock::given(method("GET"))
        .and(path("/demo-s3-bucket/notes.txt"))
        .and(header("range", "bytes=0-63"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-type", "text/plain")
                .insert_header(
                    "content-range",
                    format!("bytes 0-{}/2048", text_body.len() - 1),
                )
                .set_body_string(text_body),
        )
        .mount(&server)
        .await;

    let bin_bytes = vec![0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00, 0x00];
    Mock::given(method("GET"))
        .and(path("/demo-s3-bucket/bin.dat"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/octet-stream")
                .set_body_bytes(bin_bytes.clone()),
        )
        .mount(&server)
        .await;

    let out = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "preview",
            "demo-s3-bucket",
            "notes.txt",
            "--max-bytes",
            "64",
            "--region",
            "us-east-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["is_binary"], false);
    assert_eq!(val["truncated"], true);
    assert_eq!(val["total_size"], 2048);
    assert!(
        !val["content"]
            .as_str()
            .unwrap()
            .contains("s3-demo-secret-val")
    );
    assert!(val["content"].as_str().unwrap().contains("line=2"));

    let out_bin = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "preview",
            "demo-s3-bucket",
            "bin.dat",
            "--region",
            "us-east-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_bin.status.success());
    let val_bin: Value = serde_json::from_slice(&out_bin.stdout).unwrap();
    assert_eq!(val_bin["is_binary"], true);
    assert!(val_bin["content"].is_null());

    let out_raw = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "preview",
            "demo-s3-bucket",
            "bin.dat",
            "--region",
            "us-east-1",
            "--raw",
        ])
        .output()
        .unwrap();
    assert!(out_raw.status.success());
    assert_eq!(out_raw.stdout, bin_bytes);
}

#[cfg(feature = "aws")]
#[tokio::test]
async fn aws_s3_download_cp_streaming_to_file() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let payload = b"streaming s3 download bytes".to_vec();

    Mock::given(method("GET"))
        .and(path("/demo-s3-bucket/archive/out.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.clone()))
        .mount(&server)
        .await;

    let dest = tmp.path().join("s3-out").join("out.bin");
    let out = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "download",
            "demo-s3-bucket",
            "archive/out.bin",
            dest.to_str().unwrap(),
            "--region",
            "us-east-1",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(tokio::fs::read(&dest).await.unwrap(), payload);
}

#[cfg(feature = "aws")]
#[tokio::test]
async fn aws_s3_upload_delete_harden_dry_run_and_apply() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("report.txt");
    tokio::fs::write(&src, b"s3 streaming upload body")
        .await
        .unwrap();

    // Mount upload PUT
    Mock::given(method("PUT"))
        .and(path("/demo-s3-bucket/uploads/report.txt"))
        .and(header("content-type", "text/plain"))
        .respond_with(ResponseTemplate::new(200).insert_header("etag", "\"etag-up\""))
        .mount(&server)
        .await;

    // Mount delete DELETE
    Mock::given(method("DELETE"))
        .and(path("/demo-s3-bucket/uploads/old.txt"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    // Mount harden GETs + PUTs
    Mock::given(method("GET"))
        .and(path("/demo-s3-bucket"))
        .and(query_param("publicAccessBlock", ""))
        .respond_with(ResponseTemplate::new(404).set_body_string(
            r#"<Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>none</Message></Error>"#,
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/demo-s3-bucket"))
        .and(query_param("versioning", ""))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"<VersioningConfiguration/>"#))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/demo-s3-bucket"))
        .and(query_param("publicAccessBlock", ""))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/demo-s3-bucket"))
        .and(query_param("versioning", ""))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    // 1. Upload dry-run (0 writes) vs --apply
    let up_dry = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "upload",
            src.to_str().unwrap(),
            "demo-s3-bucket",
            "uploads/report.txt",
            "--content-type",
            "text/plain",
            "--region",
            "us-east-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(up_dry.status.success());
    let up_dry_v: Value = serde_json::from_slice(&up_dry.stdout).unwrap();
    assert_eq!(up_dry_v["dry_run"], true);
    assert_eq!(up_dry_v["counts"]["will_change"], 1);
    assert!(server.received_requests().await.unwrap().is_empty());

    let up_apply = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "upload",
            src.to_str().unwrap(),
            "demo-s3-bucket",
            "uploads/report.txt",
            "--content-type",
            "text/plain",
            "--region",
            "us-east-1",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        up_apply.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&up_apply.stderr)
    );
    let up_apply_v: Value = serde_json::from_slice(&up_apply.stdout).unwrap();
    assert_eq!(up_apply_v["dry_run"], false);
    assert_eq!(up_apply_v["counts"]["applied"], 1);

    // 2. Delete dry-run vs --yes
    let rm_dry = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "rm",
            "demo-s3-bucket",
            "uploads/old.txt",
            "--region",
            "us-east-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rm_dry.status.success());
    let rm_dry_v: Value = serde_json::from_slice(&rm_dry.stdout).unwrap();
    assert_eq!(rm_dry_v["dry_run"], true);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method != wiremock::http::Method::DELETE)
    );

    let rm_apply = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "delete",
            "demo-s3-bucket",
            "uploads/old.txt",
            "--region",
            "us-east-1",
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rm_apply.status.success());
    let rm_apply_v: Value = serde_json::from_slice(&rm_apply.stdout).unwrap();
    assert_eq!(rm_apply_v["counts"]["applied"], 1);

    // 3. Harden dry-run (0 PUTs on publicAccessBlock/versioning) vs --apply
    let h_dry = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "harden",
            "demo-s3-bucket",
            "--region",
            "us-east-1",
            "--enforce-pap",
            "--versioning",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(h_dry.status.success());
    let h_dry_v: Value = serde_json::from_slice(&h_dry.stdout).unwrap();
    assert_eq!(h_dry_v["dry_run"], true);
    assert_eq!(h_dry_v["counts"]["will_change"], 1);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/demo-s3-bucket")
            .all(|r| r.method == wiremock::http::Method::GET)
    );

    let h_apply = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "harden",
            "demo-s3-bucket",
            "--region",
            "us-east-1",
            "--enforce-pap",
            "--versioning",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        h_apply.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&h_apply.stderr)
    );
    let h_apply_v: Value = serde_json::from_slice(&h_apply.stdout).unwrap();
    assert_eq!(h_apply_v["dry_run"], false);
    assert_eq!(h_apply_v["counts"]["applied"], 1);
    let put_count = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/demo-s3-bucket" && r.method == wiremock::http::Method::PUT)
        .count();
    assert_eq!(put_count, 2);
}

#[cfg(feature = "aws")]
#[tokio::test]
async fn aws_s3_audit_min_severity_and_readonly_refusal() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_s3_discovery_buckets(&server).await;

    // 1. Audit with --min-severity high
    let audit = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "audit",
            "-a",
            "111122223333",
            "--min-severity",
            "high",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        audit.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let val: Value = serde_json::from_slice(&audit.stdout).unwrap();
    assert_eq!(val["provider"], "aws");
    assert_eq!(val["buckets_scanned"], 2);
    assert_eq!(val["buckets_with_findings"], 1);
    let findings = val["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(
        findings
            .iter()
            .all(|f| matches!(f["severity"].as_str(), Some("high" | "critical")))
    );

    // 2. Global --readonly refuses --apply on S3 mutations
    let ro = kctl_aws(&server, &tmp)
        .args([
            "--readonly",
            "aws",
            "s3",
            "rm",
            "demo-s3-bucket",
            "k.txt",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(!ro.status.success());
    assert!(String::from_utf8_lossy(&ro.stderr).contains("read-only mode"));

    // 3. Config defaults.readonly refuses --apply on S3 mutations
    let cfg_dir = tmp.path().join("config");
    tokio::fs::create_dir_all(&cfg_dir).await.unwrap();
    tokio::fs::write(cfg_dir.join("config.toml"), "[defaults]\nreadonly = true\n")
        .await
        .unwrap();

    let ro_cfg = kctl_aws(&server, &tmp)
        .args([
            "aws",
            "s3",
            "harden",
            "demo-s3-bucket",
            "--enforce-pap",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(!ro_cfg.status.success());
    assert!(String::from_utf8_lossy(&ro_cfg.stderr).contains("defaults.readonly"));
}

#[tokio::test]
async fn gcp_and_aws_human_tables_recommended_harden_and_validation() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_gcp_project(&server, "demo-alpha").await;

    Mock::given(method("GET"))
        .and(path("/storage/v1/b"))
        .and(query_param("project", "demo-alpha"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [gcs_open_bucket_json("alpha-open")]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/b/alpha-open"))
        .respond_with(ResponseTemplate::new(200).set_body_json(gcs_open_bucket_json("alpha-open")))
        .mount(&server)
        .await;

    // Human table output for buckets & audit
    let tbl = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "buckets", "-p", "demo-alpha"])
        .output()
        .unwrap();
    assert!(tbl.status.success());
    assert!(String::from_utf8_lossy(&tbl.stdout).contains("alpha-open"));

    let aud = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "audit", "-p", "demo-alpha"])
        .output()
        .unwrap();
    assert!(aud.status.success());
    assert!(String::from_utf8_lossy(&aud.stdout).contains("alpha-open"));

    // Default harden with no flags uses BucketHardeningSpec::recommended() (dry-run human output)
    let rec = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "harden", "alpha-open"])
        .output()
        .unwrap();
    assert!(rec.status.success());
    assert!(String::from_utf8_lossy(&rec.stdout).contains("storage.harden_bucket"));
    assert!(String::from_utf8_lossy(&rec.stderr).contains("dry-run complete"));

    // Empty --kms-key rejected cleanly
    let bad_kms = kctl_gcp(&server, &tmp)
        .args(["gcp", "storage", "harden", "alpha-open", "--kms-key", "   "])
        .output()
        .unwrap();
    assert!(!bad_kms.status.success());
    assert!(String::from_utf8_lossy(&bad_kms.stderr).contains("--kms-key must not be empty"));

    #[cfg(feature = "aws")]
    {
        mount_s3_discovery_buckets(&server).await;
        let s3_tbl = kctl_aws(&server, &tmp)
            .args(["aws", "s3", "buckets", "-a", "111122223333"])
            .output()
            .unwrap();
        assert!(s3_tbl.status.success());
        assert!(String::from_utf8_lossy(&s3_tbl.stdout).contains("demo-open-s3"));

        let s3_aud = kctl_aws(&server, &tmp)
            .args(["aws", "s3", "audit", "-a", "111122223333"])
            .output()
            .unwrap();
        assert!(s3_aud.status.success());
        assert!(String::from_utf8_lossy(&s3_aud.stdout).contains("demo-open-s3"));
    }
}
