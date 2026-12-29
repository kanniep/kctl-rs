//! End-to-end IAM CLI tests (assert_cmd + wiremock): list JSON, dry-run safety,
//! apply, revoke non-TTY, and bulk role update planning.

use assert_cmd::Command;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn kctl(server: &MockServer, tmp: &tempfile::TempDir) -> Command {
    let mut cmd = Command::cargo_bin("kctl").unwrap();
    cmd.env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CRM_V3_ENDPOINT", server.uri())
        .env("KCTL_IAM_ENDPOINT", server.uri())
        .env("KCTL_CAI_ENDPOINT", server.uri());
    cmd
}

async fn mount_project(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v3/projects/demo-alpha"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projectId": "demo-alpha",
            "projectNumber": "111111",
            "name": "demo-alpha",
            "displayName": "Demo Alpha",
            "state": "ACTIVE",
            "parent": { "type": "organization", "id": "111111" }
        })))
        .mount(server)
        .await;
}

async fn mount_get_policy(server: &MockServer, policy: Value) {
    Mock::given(method("POST"))
        .and(path("/v3/projects/demo-alpha:getIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(policy))
        .mount(server)
        .await;
}

#[tokio::test]
async fn iam_list_json_project_scope_returns_bindings_and_principals() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_project(&server).await;
    mount_get_policy(
        &server,
        json!({
            "version": 3,
            "etag": "BwX",
            "bindings": [
                { "role": "roles/viewer", "members": ["user:alice@example.com"] },
                { "role": "roles/owner", "members": ["allUsers"] }
            ]
        }),
    )
    .await;

    let out = kctl(&server, &tmp)
        .args(["gcp", "iam", "list", "-p", "demo-alpha", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(value["counts"]["bindings"], 2);
    assert_eq!(value["counts"]["principals"], 2);
    let bindings = value["bindings"].as_array().unwrap();
    assert_eq!(bindings.len(), 2);
    assert!(
        bindings
            .iter()
            .any(|b| b["member"] == "allUsers" && b["is_public"] == true)
    );
    assert!(
        bindings
            .iter()
            .any(|b| b["member"] == "user:alice@example.com" && b["role"] == "roles/viewer")
    );
    let principals = value["principals"].as_array().unwrap();
    assert!(principals.iter().any(|p| p["member"] == "allUsers"));

    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|r| !r.url.path().ends_with(":setIamPolicy"))
    );
}

#[tokio::test]
async fn iam_grant_defaults_to_dry_run_without_writes() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_project(&server).await;
    mount_get_policy(
        &server,
        json!({ "version": 3, "etag": "BwX", "bindings": [] }),
    )
    .await;

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "iam",
            "grant",
            "-p",
            "demo-alpha",
            "--member",
            "user:alice@example.com",
            "--role",
            "roles/viewer",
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
    assert!(stdout.contains("DRY-RUN plan"), "stdout: {stdout}");
    assert!(stdout.contains("will change"), "stdout: {stdout}");
    assert!(stderr.contains("dry-run"), "stderr: {stderr}");

    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|r| !r.url.path().ends_with(":setIamPolicy"))
    );
}

#[tokio::test]
async fn iam_grant_apply_writes_policy_once() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_project(&server).await;
    mount_get_policy(
        &server,
        json!({ "version": 3, "etag": "BwX", "bindings": [] }),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/v3/projects/demo-alpha:setIamPolicy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": 3,
            "etag": "BwY",
            "bindings": [
                { "role": "roles/viewer", "members": ["user:alice@example.com"] }
            ]
        })))
        .mount(&server)
        .await;

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "iam",
            "grant",
            "-p",
            "demo-alpha",
            "--member",
            "user:alice@example.com",
            "--role",
            "roles/viewer",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("applied"), "stdout: {stdout}");

    let requests = server.received_requests().await.unwrap();
    let set_requests: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path().ends_with(":setIamPolicy"))
        .collect();
    assert_eq!(set_requests.len(), 1);
    let body = String::from_utf8_lossy(&set_requests[0].body);
    assert!(body.contains("roles/viewer"), "body: {body}");
    assert!(body.contains("user:alice@example.com"), "body: {body}");
}

#[tokio::test]
async fn iam_revoke_non_tty_without_apply_stays_dry_run() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    mount_project(&server).await;
    mount_get_policy(
        &server,
        json!({
            "version": 3,
            "etag": "BwX",
            "bindings": [
                { "role": "roles/viewer", "members": ["user:alice@example.com"] }
            ]
        }),
    )
    .await;

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "iam",
            "revoke",
            "-p",
            "demo-alpha",
            "--member",
            "user:alice@example.com",
            "--role",
            "roles/viewer",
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
    assert!(stdout.contains("DRY-RUN plan"), "stdout: {stdout}");
    assert!(stdout.contains("will change"), "stdout: {stdout}");
    assert!(stderr.contains("dry-run"), "stderr: {stderr}");

    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|r| !r.url.path().ends_with(":setIamPolicy"))
    );
}

#[tokio::test]
async fn iam_roles_update_bulk_plan_has_no_writes() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    for (id, title) in [("demoAdmin", "Demo Admin"), ("demoViewer", "Demo Viewer")] {
        let name = format!("organizations/111111/roles/{id}");
        Mock::given(method("GET"))
            .and(path(format!("/v1/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": name,
                "title": title,
                "description": "",
                "includedPermissions": ["storage.objects.list"],
                "stage": "GA",
                "etag": "BwX"
            })))
            .mount(&server)
            .await;
    }

    let out = kctl(&server, &tmp)
        .args([
            "gcp",
            "iam",
            "roles",
            "update",
            "--role",
            "organizations/111111/roles/demoAdmin",
            "--role",
            "organizations/111111/roles/demoViewer",
            "--add-permission",
            "storage.objects.get",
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
    assert!(stdout.contains("DRY-RUN plan"), "stdout: {stdout}");
    assert!(stdout.contains("will change"), "stdout: {stdout}");
    assert!(stdout.contains("demoAdmin"), "stdout: {stdout}");
    assert!(stdout.contains("demoViewer"), "stdout: {stdout}");
    assert!(stderr.contains("dry-run"), "stderr: {stderr}");

    let requests = server.received_requests().await.unwrap();
    assert!(!requests.is_empty());
    assert!(
        requests.iter().all(|r| r.method.as_str() == "GET"),
        "unexpected non-GET requests: {:?}",
        requests
            .iter()
            .map(|r| format!("{} {}", r.method, r.url.path()))
            .collect::<Vec<_>>()
    );
}
