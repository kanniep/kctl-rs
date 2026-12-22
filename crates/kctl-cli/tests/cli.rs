//! End-to-end CLI tests (assert_cmd + wiremock): dispatch rules, config, scope tree.

use assert_cmd::Command;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn kctl() -> Command {
    Command::cargo_bin("kctl").unwrap()
}

#[test]
fn version_flag_is_fast_and_correct() {
    kctl()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicates::str::contains(format!(
            "kctl {}",
            env!("CARGO_PKG_VERSION")
        )));
}

#[test]
fn help_lists_gcp_resources() {
    kctl()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("resources"));
}

#[test]
fn bare_invocation_on_non_tty_prints_help() {
    kctl()
        .assert()
        .success()
        .stdout(predicates::str::contains("Usage:"));
}

#[test]
fn tui_on_non_tty_exits_2() {
    kctl()
        .arg("tui")
        .assert()
        .code(2)
        .stderr(predicates::str::contains("interactive TTY"));
}

#[test]
fn tree_without_scope_fails_with_usage_hint() {
    kctl()
        .args(["gcp", "resources", "tree"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("provide a scope"));
}

#[test]
fn config_init_set_show_use_profile_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config");
    let cmd = || {
        let mut c = kctl();
        c.env("KCTL_CONFIG_DIR", &cfg_dir);
        c
    };
    cmd().args(["config", "init"]).assert().success();
    cmd()
        .args(["config", "set", "defaults.quota_project", "ops-alpha"])
        .assert()
        .success();
    let out = cmd().args(["config", "show", "--json"]).assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["config"]["defaults"]["quota_project"], "ops-alpha");

    std::fs::create_dir_all(cfg_dir.join("profiles")).unwrap();
    std::fs::write(
        cfg_dir.join("profiles").join("acme.toml"),
        "name = \"acme\"\norg_id = \"123456789012\"\n",
    )
    .unwrap();
    cmd()
        .args(["config", "use-profile", "acme"])
        .assert()
        .success();
    let out = cmd().args(["config", "show", "--json"]).assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["active_profile"]["name"], "acme");
    assert_eq!(v["profiles"], json!(["acme"]));

    cmd()
        .args(["config", "use-profile", "ghost"])
        .assert()
        .failure();
    cmd()
        .args(["config", "set", "bogus.key", "x"])
        .assert()
        .failure();
}

#[tokio::test]
async fn resources_tree_resolves_org_scope_via_crm() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v3/folders"))
        .and(query_param("parent", "organizations/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"folders": [
            {"name": "folders/100", "displayName": "Production", "state": "ACTIVE"}
        ]})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects"))
        .and(query_param("parent", "organizations/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"projects": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/folders"))
        .and(query_param("parent", "folders/100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"folders": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects"))
        .and(query_param("parent", "folders/100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"projects": [
            {"projectId": "app-pro", "name": "projects/1234", "displayName": "App", "parent": "folders/100", "state": "ACTIVE"}
        ]})))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args(["gcp", "resources", "tree", "--org", "1"]);
    cmd.assert()
        .success()
        .stdout(predicates::str::contains("Production [folder 100]"))
        .stdout(predicates::str::contains("app-pro [project]"))
        .stdout(predicates::str::contains("1 projects, 1 folders"));

    let mut cmd = kctl();
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args([
            "gcp",
            "resources",
            "tree",
            "--org",
            "organizations/1",
            "--json",
        ]);
    let out = cmd.assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["projects"][0]["project_id"], "app-pro");
    assert_eq!(
        v["projects"][0]["ancestry_path"],
        json!(["org/1", "Production"])
    );
    assert_eq!(v["cai_roots"][0]["kind"], "organization");
}

#[tokio::test]
async fn resources_search_streams_cai_json_and_table() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v3/folders"))
        .and(query_param("parent", "organizations/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"folders": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects"))
        .and(query_param("parent", "organizations/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"projects": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .and(query_param("readMask", "*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"name": "//run.googleapis.com/projects/app-pro/locations/l/services/api", "assetType": "run.googleapis.com/Service", "state": "ACTIVE"},
            {"name": "//sqladmin.googleapis.com/projects/app-pro/instances/ledger", "assetType": "sqladmin.googleapis.com/Instance", "state": "RUNNABLE"}
        ]})))
        .expect(2)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CAI_ENDPOINT", server.uri())
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args(["gcp", "resources", "search", "--org", "1", "--json"]);
    let out = cmd.assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["count"], 2);
    assert_eq!(v["items"][0]["project"], "app-pro");
    assert_eq!(v["items"][0]["name"], "api");
    assert_eq!(
        v["items"][1]["asset_type"],
        "sqladmin.googleapis.com/Instance"
    );

    let mut cmd = kctl();
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CAI_ENDPOINT", server.uri())
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args(["gcp", "resources", "search", "--org", "1"]);
    cmd.assert()
        .success()
        .stdout(predicates::str::contains("api"))
        .stdout(predicates::str::contains("2 resources"));
}

#[tokio::test]
async fn search_type_filter_is_sent_server_side() {
    let server = MockServer::start().await;
    for p in ["/v3/folders", "/v3/projects"] {
        Mock::given(method("GET"))
            .and(path(p))
            .and(query_param("parent", "organizations/1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .and(query_param("assetTypes", "redis.googleapis.com/Instance"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"name": "//redis.googleapis.com/projects/app-pro/locations/l/instances/cache", "assetType": "redis.googleapis.com/Instance"}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CAI_ENDPOINT", server.uri())
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args([
            "gcp",
            "resources",
            "search",
            "--org",
            "1",
            "--type",
            "redis.googleapis.com/Instance",
            "--json",
        ]);
    let out = cmd.assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["count"], 1);
    assert_eq!(v["items"][0]["name"], "cache");
}

// ---- M2: fleet maintenance CLI gates -------------------------------------------------

fn ma_env(cmd: &mut Command, server: &MockServer, tmp: &tempfile::TempDir) {
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CAI_ENDPOINT", server.uri())
        .env("KCTL_SQL_ENDPOINT", format!("{}/sql", server.uri()))
        .env("KCTL_REDIS_ENDPOINT", format!("{}/redis", server.uri()))
        .env("KCTL_ALLOYDB_ENDPOINT", format!("{}/alloydb", server.uri()))
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"));
}

async fn mount_empty_org(server: &MockServer) {
    for p in ["/v3/folders", "/v3/projects"] {
        Mock::given(method("GET"))
            .and(path(p))
            .and(query_param("parent", "organizations/1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(server)
            .await;
    }
}

async fn mount_cai(server: &MockServer, asset_type: &str, name: &str) {
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .and(query_param("assetTypes", asset_type))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"name": name, "assetType": asset_type}
        ]})))
        .mount(server)
        .await;
}

fn sql_fixture() -> Value {
    json!({
        "name": "ledger", "region": "asia-southeast1", "state": "RUNNABLE",
        "maintenanceVersion": "PG_16_1",
        "availableMaintenanceVersions": ["PG_16_1", "PG_16_2"],
        "settings": {"maintenanceWindow": {"day": 1, "hour": 1, "updateTrack": "canary"}}
    })
}

#[tokio::test]
async fn sql_list_json_via_cai_prefilter() {
    let server = MockServer::start().await;
    mount_empty_org(&server).await;
    mount_cai(
        &server,
        "sqladmin.googleapis.com/Instance",
        "//sqladmin.googleapis.com/projects/app-pro/instances/ledger",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [sql_fixture()]})))
        .expect(1)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    ma_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args(["gcp", "sql", "list", "--org", "1", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["service"], "sql");
    assert_eq!(v["counts"]["update_available"], 1);
    assert_eq!(v["items"][0]["name"], "ledger");
    assert_eq!(v["items"][0]["window_day"], "MONDAY");
}

#[tokio::test]
async fn sql_set_window_defaults_to_dry_run_no_writes() {
    let server = MockServer::start().await;
    mount_empty_org(&server).await;
    mount_cai(
        &server,
        "sqladmin.googleapis.com/Instance",
        "//sqladmin.googleapis.com/projects/app-pro/instances/ledger",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [sql_fixture()]})))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/sql/projects/app-pro/instances/ledger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/op1"})))
        .expect(0)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    ma_env(&mut cmd, &server, &tmp);
    cmd.args([
        "gcp",
        "sql",
        "set-window",
        "--org",
        "1",
        "--day",
        "SUN",
        "--hour",
        "2",
        "--track",
        "stable",
    ])
    .assert()
    .success()
    .stdout(predicates::str::contains("DRY-RUN"))
    .stdout(predicates::str::contains("WILL CHANGE"))
    .stdout(predicates::str::contains("SUN 02:00 UTC (stable)"));
}

#[tokio::test]
async fn sql_set_window_apply_executes_and_polls() {
    let server = MockServer::start().await;
    mount_empty_org(&server).await;
    mount_cai(
        &server,
        "sqladmin.googleapis.com/Instance",
        "//sqladmin.googleapis.com/projects/app-pro/instances/ledger",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [sql_fixture()]})))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/sql/projects/app-pro/instances/ledger"))
        .and(wiremock::matchers::body_json(json!({"settings": {"maintenanceWindow": {"day": 7, "hour": 2, "updateTrack": "stable"}}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/op1"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/operations/op1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "DONE"})))
        .expect(1)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    ma_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args([
            "gcp",
            "sql",
            "set-window",
            "--org",
            "1",
            "--day",
            "SUN",
            "--hour",
            "2",
            "--track",
            "stable",
            "--apply",
            "--poll-interval",
            "0.01",
            "--timeout",
            "5",
            "--json",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["counts"]["updated"], 1);
    assert_eq!(v["results"][0]["status"], "UPDATED");
    assert_eq!(v["results"][0]["target_window"], "SUN 02:00 UTC (stable)");
}

#[tokio::test]
async fn sql_ma_check_compat_alias() {
    let server = MockServer::start().await;
    mount_empty_org(&server).await;
    mount_cai(
        &server,
        "sqladmin.googleapis.com/Instance",
        "//sqladmin.googleapis.com/projects/app-pro/instances/ledger",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [sql_fixture()]})))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    ma_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args(["gcp", "sql", "ma", "check", "--org", "1", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["items"][0]["name"], "ledger");
}

#[tokio::test]
async fn memorystore_alias_lists_redis() {
    let server = MockServer::start().await;
    mount_empty_org(&server).await;
    mount_cai(
        &server,
        "redis.googleapis.com/Instance",
        "//redis.googleapis.com/projects/app-pro/locations/asia-southeast1/instances/cache",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/redis/projects/app-pro/locations/-/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"instances": [
            {"name": "projects/app-pro/locations/asia-southeast1/instances/cache", "state": "READY",
             "maintenanceVersion": "R7_1", "availableMaintenanceVersions": ["R7_2"],
             "maintenancePolicy": {"weeklyMaintenanceWindow": [{"day": "SATURDAY", "startTime": {"hours": 20}}]}}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    ma_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args(["gcp", "memorystore", "list", "--org", "1", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["service"], "memorystore");
    assert_eq!(v["items"][0]["name"], "cache");
    assert_eq!(v["items"][0]["window_day"], "SATURDAY");
    assert_eq!(v["items"][0]["window_hour"], 20);
}

#[tokio::test]
async fn alloydb_deny_period_dry_run() {
    let server = MockServer::start().await;
    mount_empty_org(&server).await;
    mount_cai(
        &server,
        "alloydb.googleapis.com/Cluster",
        "//alloydb.googleapis.com/projects/app-pro/locations/asia-southeast1/clusters/analytics",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/alloydb/projects/app-pro/locations/-/clusters"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"clusters": [
            {"name": "projects/app-pro/locations/asia-southeast1/clusters/analytics", "state": "READY",
             "maintenanceUpdatePolicy": {"maintenanceWindows": [{"day": "MONDAY", "startTime": {"hours": 3}}]}}
        ]})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/alloydb/projects/app-pro/locations/-/clusters/-/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"instances": [
            {"name": "projects/app-pro/locations/asia-southeast1/clusters/analytics/instances/i1", "maintenanceVersionName": "v1"}
        ]})))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "operations/x"})))
        .expect(0)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    ma_env(&mut cmd, &server, &tmp);
    cmd.args([
        "gcp",
        "alloydb",
        "deny-period",
        "--org",
        "1",
        "--start",
        "2026-12-20",
        "--end",
        "2026-12-25",
    ])
    .assert()
    .success()
    .stdout(predicates::str::contains("DRY-RUN"))
    .stdout(predicates::str::contains("2026-12-20 .. 2026-12-25"));
}

// ---- M3: Cloud Run ---------------------------------------------------------------------

fn run_env(cmd: &mut Command, server: &MockServer, tmp: &tempfile::TempDir) {
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CAI_ENDPOINT", server.uri())
        .env("KCTL_RUN_ENDPOINT", format!("{}/run", server.uri()))
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"));
}

fn run_fixture() -> Value {
    json!({
        "name": "projects/app-pro/locations/asia-southeast1/services/api",
        "uri": "https://api-xyz.a.run.app",
        "ingress": "INGRESS_TRAFFIC_ALL",
        "etag": "etag-1",
        "labels": {"env": "pro", "team": "platform"},
        "template": {
            "scaling": {"minInstanceCount": 2, "maxInstanceCount": 10},
            "vpcAccess": {"egress": "PRIVATE_RANGES_ONLY"}
        }
    })
}

async fn mount_run_discovery(server: &MockServer) {
    mount_empty_org(server).await;
    mount_cai(
        server,
        "run.googleapis.com/Service",
        "//run.googleapis.com/projects/app-pro/locations/asia-southeast1/services/api",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/-/services"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"services": [run_fixture()]})),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/run/projects/app-pro/locations/-/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobs": []})))
        .mount(server)
        .await;
}

#[tokio::test]
async fn run_list_json_via_cai_prefilter() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    run_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args(["gcp", "run", "list", "--org", "1", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["service"], "run");
    assert_eq!(v["counts"]["services"], 1);
    assert_eq!(v["items"][0]["name"], "api");
    assert_eq!(v["items"][0]["min_instances"], 2);
    assert_eq!(v["items"][0]["max_instances"], 10);
}

#[tokio::test]
async fn run_scale_defaults_to_dry_run_no_writes() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("PATCH"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/services/api",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"name": "projects/app-pro/locations/asia-southeast1/operations/op1"}),
        ))
        .expect(0)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    run_env(&mut cmd, &server, &tmp);
    cmd.args([
        "gcp", "run", "scale", "--org", "1", "--min", "0", "--max", "20",
    ])
    .assert()
    .success()
    .stdout(predicates::str::contains("DRY-RUN"))
    .stdout(predicates::str::contains("WILL CHANGE"))
    .stdout(predicates::str::contains("min_instances"));
}

#[tokio::test]
async fn run_scale_apply_executes_and_polls() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("PATCH"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/services/api",
        ))
        .and(query_param(
            "updateMask",
            "template.scaling.minInstanceCount,template.scaling.maxInstanceCount",
        ))
        .and(body_json(json!({
            "template": {"scaling": {"minInstanceCount": 0, "maxInstanceCount": 20}},
            "etag": "etag-1"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"name": "projects/app-pro/locations/asia-southeast1/operations/op1"}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/operations/op1",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .expect(1)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    run_env(&mut cmd, &server, &tmp);
    cmd.args([
        "gcp",
        "run",
        "scale",
        "--org",
        "1",
        "--min",
        "0",
        "--max",
        "20",
        "--apply",
        "--poll-interval",
        "0.01",
        "--timeout",
        "5",
    ])
    .assert()
    .success()
    .stdout(predicates::str::contains("SCALED"));
}

#[tokio::test]
async fn run_set_labels_apply_merges_and_removes() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("PATCH"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/services/api",
        ))
        .and(query_param("updateMask", "labels"))
        .and(body_json(
            json!({"labels": {"env": null, "team": "sre"}, "etag": "etag-1"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"name": "projects/app-pro/locations/asia-southeast1/operations/op1"}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/operations/op1",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    run_env(&mut cmd, &server, &tmp);
    cmd.args([
        "gcp",
        "run",
        "set-labels",
        "--org",
        "1",
        "--labels",
        "team=sre",
        "--remove",
        "env",
        "--apply",
        "--poll-interval",
        "0.01",
        "--timeout",
        "5",
    ])
    .assert()
    .success()
    .stdout(predicates::str::contains("LABELED"));
}

#[tokio::test]
async fn run_nat_audit_json_parity() {
    let server = MockServer::start().await;
    mount_empty_org(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1/organizations/1:searchAllResources"))
        .and(query_param("assetTypes", "run.googleapis.com/Service"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"name": "//run.googleapis.com/projects/app-pro/locations/l/services/api", "assetType": "run.googleapis.com/Service", "displayName": "api",
             "versionedResources": [{"resource": {"spec": {"template": {"metadata": {"annotations": {"autoscaling.knative.dev/minScale": "3"}}}}}}]},
            {"name": "//run.googleapis.com/projects/app-pro/locations/l/jobs/nightly", "assetType": "run.googleapis.com/Job"},
            {"name": "//run.googleapis.com/projects/dev-alpha/locations/l/services/web", "assetType": "run.googleapis.com/Service",
             "versionedResources": [{"resource": {"template": {"scaling": {"minInstanceCount": 9}}}}]}
        ]})))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    run_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args(["gcp", "run", "nat-audit", "--org", "1", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["services_and_jobs"], 2);
    assert_eq!(v["total_instances"], 4);
    assert_eq!(v["as_is"]["total_ports"], 256);
    assert_eq!(v["as_is"]["nat_ip_capacity_pct"], 0.4);
    assert_eq!(v["as_is"]["remaining_instances_per_nat_ip"], 1004);
    assert_eq!(v["to_be"]["total_ports"], 1024);
    assert_eq!(v["to_be"]["nat_ip_capacity_pct"], 1.59);
    assert_eq!(v["to_be"]["remaining_instances_per_nat_ip"], 248);
}

// ---- M4: self-update -------------------------------------------------------------------

#[tokio::test]
async fn update_check_reports_latest() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/kanniep/kctl-rs/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tag_name": "v9.9.9", "assets": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    kctl()
        .env("KCTL_UPDATE_API_BASE", server.uri())
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args(["update", "--check"])
        .assert()
        .success()
        .stdout(predicates::str::contains("latest:  9.9.9"))
        .stdout(predicates::str::contains("update available"));
}

#[tokio::test]
async fn update_non_tty_requires_yes() {
    let server = MockServer::start().await;
    let asset_name = kctl_cli::commands::update::platform_asset_name().unwrap();
    let asset_url = format!("{}/dl/{}", server.uri(), asset_name);
    let sums_url = format!("{}/dl/SHA256SUMS.txt", server.uri());
    Mock::given(method("GET"))
        .and(path("/repos/kanniep/kctl-rs/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tag_name": "v9.9.9",
            "assets": [
                {"name": asset_name.as_str(), "browser_download_url": asset_url},
                {"name": "SHA256SUMS.txt", "browser_download_url": sums_url}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/dl/SHA256SUMS.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!("abcd  {asset_name}\n")))
        .mount(&server)
        .await;
    // No --yes on non-TTY stdin -> refuse before any download/replace.
    Mock::given(method("GET"))
        .and(path(format!("/dl/{asset_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".to_vec()))
        .expect(0)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    kctl()
        .env("KCTL_UPDATE_API_BASE", server.uri())
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args(["update"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("pass --yes"));
}

// ---- M5b: observability CLI --------------------------------------------------------------

fn obs_env(cmd: &mut Command, server: &MockServer, tmp: &tempfile::TempDir) {
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CAI_ENDPOINT", server.uri())
        .env("KCTL_RUN_ENDPOINT", format!("{}/run", server.uri()))
        .env("KCTL_MONITORING_ENDPOINT", format!("{}/mon", server.uri()))
        .env("KCTL_LOGGING_ENDPOINT", format!("{}/log", server.uri()))
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"));
}

#[tokio::test]
async fn metrics_run_json_curated_series() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/app-pro/timeSeries"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"timeSeries": [
            {"metric": {"type": "run.googleapis.com/request_count"},
             "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}},
             "points": [
                {"interval": {"endTime": "2023-11-14T22:13:20Z"}, "value": {"doubleValue": 9.0}},
                {"interval": {"endTime": "2023-11-14T22:12:20Z"}, "value": {"doubleValue": 4.0}}
             ]}
        ]})))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    obs_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args([
            "gcp",
            "metrics",
            "run",
            "--org",
            "1",
            "--resource",
            "api",
            "--range",
            "1h",
            "--json",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["service"], "run");
    assert_eq!(v["range"], "1h");
    assert_eq!(v["resources"][0]["display"], "app-pro/api");
    let metrics = v["resources"][0]["metrics"].as_array().unwrap();
    assert!(metrics.len() >= 4);
    assert_eq!(metrics[0]["current"], 9.0);
}

#[tokio::test]
async fn logs_run_json_resource_scoped() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("POST"))
        .and(path("/log/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [
            {"timestamp": "2023-11-14T22:13:20Z", "severity": "ERROR", "textPayload": "boom",
             "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    obs_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args([
            "gcp",
            "logs",
            "run",
            "--org",
            "1",
            "--resource",
            "api",
            "--severity",
            "ERROR",
            "--json",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["resources"][0]["entries"][0]["severity"], "ERROR");
    assert_eq!(v["resources"][0]["entries"][0]["message"], "boom");
}

#[tokio::test]
async fn metrics_unknown_service_errors() {
    let tmp = tempfile::tempdir().unwrap();
    kctl()
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args(["gcp", "metrics", "bogus", "--org", "1"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("unknown service"));
}

// ---- M6b: investigation CLI --------------------------------------------------------------

fn inv_env(cmd: &mut Command, server: &MockServer, tmp: &tempfile::TempDir) {
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_CAI_ENDPOINT", server.uri())
        .env("KCTL_RUN_ENDPOINT", format!("{}/run", server.uri()))
        .env("KCTL_MONITORING_ENDPOINT", format!("{}/mon", server.uri()))
        .env(
            "KCTL_ERRORREPORTING_ENDPOINT",
            format!("{}/er", server.uri()),
        )
        .env("KCTL_TRACE_ENDPOINT", format!("{}/trace", server.uri()))
        .env("KCTL_LOGGING_ENDPOINT", format!("{}/log", server.uri()))
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"));
}

#[tokio::test]
async fn investigate_run_json_correlates() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("GET")).and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": [
            {"name": "alerts/1", "state": "OPEN", "policyName": "policies/p", "conditionName": "c", "startTime": "s"}
        ]}))).mount(&server).await;
    Mock::given(method("GET")).and(path("/er/projects/app-pro/groupStats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"errorGroupStats": [
            {"group": {"groupId": "g1", "name": "boom"}, "count": 9, "affectedServices": [{"service": "api"}]}
        ]}))).mount(&server).await;
    Mock::given(method("GET")).and(path("/trace/projects/app-pro/traces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": [
            {"traceId": "abc", "spans": [{"spanId": "1", "name": "/api", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:22Z"}]}
        ]}))).mount(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    inv_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args([
            "gcp",
            "investigate",
            "run",
            "--org",
            "1",
            "--resource",
            "api",
            "--json",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["alerts"][0]["state"], "OPEN");
    assert_eq!(v["error_groups"][0]["count"], 9);
    assert_eq!(v["error_groups"][0]["source"], "error_reporting");
    assert!(v["tracing_available"].as_bool().unwrap());
    assert_eq!(v["traces"][0]["trace_id"], "abc");
}

#[tokio::test]
async fn errors_run_json_log_fallback() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/er/projects/app-pro/groupStats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"errorGroupStats": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST")).and(path("/log/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [
            {"timestamp": "2023-11-14T22:13:20Z", "severity": "ERROR", "textPayload": "boom 1", "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}},
            {"timestamp": "2023-11-14T22:12:20Z", "severity": "ERROR", "textPayload": "boom 2", "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}}
        ]}))).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/trace/projects/app-pro/traces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": []})))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    inv_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args([
            "gcp",
            "errors",
            "run",
            "--org",
            "1",
            "--resource",
            "api",
            "--json",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["error_reporting_available"], false);
    assert_eq!(v["error_groups"][0]["source"], "logs");
    assert_eq!(v["error_groups"][0]["count"], 2);
}

#[tokio::test]
async fn trace_waterfall_with_correlated_logs_json() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/trace/projects/app-pro/traces/abc123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "traceId": "abc123",
            "spans": [
                {"spanId": "2", "parentSpanId": "1", "name": "db", "startTime": "2023-11-14T22:13:21Z", "endTime": "2023-11-14T22:13:22Z", "labels": {"/http/status_code": "500"}},
                {"spanId": "1", "name": "/api", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:23Z"}
            ]
        }))).expect(1).mount(&server).await;
    Mock::given(method("POST")).and(path("/log/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [
            {"timestamp": "2023-11-14T22:13:21Z", "severity": "ERROR", "textPayload": "db failed", "trace": "projects/app-pro/traces/abc123"}
        ]}))).expect(1).mount(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    inv_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args(["gcp", "trace", "app-pro", "abc123", "--logs", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["trace"]["spans"].as_array().unwrap().len(), 2);
    assert_eq!(v["trace"]["spans"][0]["span_id"], "1"); // sorted by start
    assert_eq!(v["correlated_logs"][0]["message"], "db failed");
}

#[tokio::test]
async fn alerts_lists_open_incidents_json() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v3/projects/app-pro"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projectId": "app-pro", "name": "projects/1234", "displayName": "App", "state": "ACTIVE"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": [
            {"name": "projects/app-pro/alertPolicies/p/alerts/a", "state": "OPEN", "policyName": "High latency", "conditionName": "latency > 1s", "startTime": "2026-12-20T02:00:00Z"}
        ]})))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    cmd.env("KCTL_CRM_ENDPOINT", server.uri())
        .env("KCTL_MONITORING_ENDPOINT", format!("{}/mon", server.uri()))
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args(["gcp", "alerts", "--project", "app-pro", "--json"]);
    let out = cmd.assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["state"], "OPEN");
    assert_eq!(v["alerts"][0]["policy_name"], "High latency");
    assert_eq!(v["alerts"][0]["state"], "OPEN");
}

#[tokio::test]
async fn trace_renders_waterfall_json() {
    let server = MockServer::start().await;
    let tid = "0123456789abcdef0123456789abcdef";
    Mock::given(method("GET"))
        .and(path(format!("/trace/projects/app-pro/traces/{tid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "traceId": tid,
            "spans": [{"spanId": "1", "name": "/api", "startTime": "2026-12-20T02:00:00Z", "endTime": "2026-12-20T02:00:02Z"}]
        })))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    cmd.env("KCTL_TRACE_ENDPOINT", format!("{}/trace", server.uri()))
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token")
        .env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .args(["gcp", "trace", "app-pro", tid, "--json"]);
    let out = cmd.assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["trace"]["trace_id"], tid);
    assert_eq!(v["trace"]["spans"].as_array().unwrap().len(), 1);
    assert_eq!(v["correlated_logs"].as_array().unwrap().len(), 0);
}

// ---- explain + traces discovery e2e (covers commands/explain.rs + run_traces) ----

async fn mount_explain_signals(server: &MockServer) {
    Mock::given(method("GET")).and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": [
            {"name": "alerts/1", "state": "OPEN", "policyName": "High latency", "conditionName": "c", "startTime": "2026-12-20T02:00:00Z"}
        ]}))).mount(server).await;
    Mock::given(method("POST")).and(path("/log/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [
            {"timestamp": "2023-11-14T22:13:20Z", "severity": "ERROR", "textPayload": "boom", "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}}
        ]}))).mount(server).await;
}

#[tokio::test]
async fn explain_run_json_ranks_findings() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    mount_explain_signals(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    inv_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args([
            "gcp",
            "explain",
            "--org",
            "1",
            "--resource",
            "api",
            "--json",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["service"], "run");
    let findings = v["resources"][0]["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["code"] == "alert-firing"));
    assert!(findings.iter().any(|f| f["severity"] == "Critical"));
}

#[tokio::test]
async fn explain_run_table_renders() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    mount_explain_signals(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    inv_env(&mut cmd, &server, &tmp);
    cmd.args(["gcp", "explain", "--org", "1", "--resource", "api"])
        .assert()
        .success()
        .stdout(predicates::str::contains("CRITICAL"))
        .stdout(predicates::str::contains("Alert firing"));
}

#[tokio::test]
async fn explain_sql_json_flags_version_behind() {
    let server = MockServer::start().await;
    mount_empty_org(&server).await;
    mount_cai(
        &server,
        "sqladmin.googleapis.com/Instance",
        "//sqladmin.googleapis.com/projects/app-pro/instances/ledger",
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/sql/projects/app-pro/instances"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [sql_fixture()]})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/log/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": []})))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    ma_env(&mut cmd, &server, &tmp);
    cmd.env("KCTL_MONITORING_ENDPOINT", format!("{}/mon", server.uri()))
        .env("KCTL_LOGGING_ENDPOINT", format!("{}/log", server.uri()));
    let out = cmd
        .args(["gcp", "explain", "--org", "1", "--service", "sql", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["service"], "sql");
    assert!(!v["resources"][0]["findings"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn traces_run_json_lists_slow_traces() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("GET")).and(path("/trace/projects/app-pro/traces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": [
            {"traceId": "abc", "spans": [{"spanId": "1", "name": "/api", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:22Z"}]}
        ]}))).mount(&server).await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    inv_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args([
            "gcp",
            "traces",
            "run",
            "--org",
            "1",
            "--resource",
            "api",
            "--json",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["traces"][0]["trace_id"], "abc");
}

#[tokio::test]
async fn investigate_run_table_renders() {
    let server = MockServer::start().await;
    mount_run_discovery(&server).await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/er/projects/app-pro/groupStats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"errorGroupStats": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST")).and(path("/log/entries:list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [
            {"timestamp": "2023-11-14T22:13:20Z", "severity": "ERROR", "textPayload": "boom", "resource": {"type": "cloud_run_revision", "labels": {"service_name": "api"}}}
        ]}))).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/trace/projects/app-pro/traces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": []})))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    inv_env(&mut cmd, &server, &tmp);
    cmd.args([
        "gcp",
        "investigate",
        "run",
        "--org",
        "1",
        "--resource",
        "api",
    ])
    .assert()
    .success()
    .stdout(predicates::str::contains("app-pro/api"));
}

// ---- M7: AI Operations Agent CLI (kctl gcp agent) ---------------------------------------

#[test]
fn agent_when_ai_disabled_fails_with_hint() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = kctl();
    cmd.env("KCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("KCTL_CACHE_DIR", tmp.path().join("cache"))
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-token");
    cmd.args(["gcp", "agent", "-p", "app-pro", "check open alerts"])
        .assert()
        .failure()
        .stderr(predicates::str::contains("disabled"));
}

#[tokio::test]
async fn agent_json_streams_tool_calls_and_stages_dry_run_proposal() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/mon/projects/app-pro/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"alerts": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/run/projects/app-pro/locations/asia-southeast1/services/api",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(run_fixture()))
        .mount(&server)
        .await;

    // First LLM call streams two parallel tool calls via SSE; second streams final prose.
    let sse_turn1 = concat!(
        "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"tool_calls\":[",
        "{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"list_alerts\",\"arguments\":\"{\\\"project\\\":\\\"app-pro\\\"}\"}},",
        "{\"index\":1,\"id\":\"c2\",\"type\":\"function\",\"function\":{\"name\":\"scale_service\",\"arguments\":\"{\\\"project\\\":\\\"app-pro\\\",\\\"location\\\":\\\"asia-southeast1\\\",\\\"service\\\":\\\"api\\\",\\\"min_instances\\\":4}\"}}",
        "]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":80,\"completion_tokens\":30,\"total_tokens\":110}}\n\n",
        "data: [DONE]\n\n"
    );
    let sse_turn2 = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"No firing alerts. \"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"Staged min=4 dry-run.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":20,\"total_tokens\":140}}\n\n",
        "data: [DONE]\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/llm/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse_turn1),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/llm/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse_turn2),
        )
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(
        cfg_dir.join("config.toml"),
        format!(
            "[defaults.ai]\nenabled = true\nbase_url = \"{}/llm/v1\"\nmodel = \"test-model\"\nauth = \"none\"\n",
            server.uri()
        ),
    )
    .unwrap();

    let mut cmd = kctl();
    inv_env(&mut cmd, &server, &tmp);
    let out = cmd
        .args([
            "gcp",
            "agent",
            "-p",
            "app-pro",
            "--json",
            "check alerts and scale api to min 4",
        ])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["final_text"], "No firing alerts. Staged min=4 dry-run.");
    assert_eq!(v["turns"], 1);
    assert_eq!(v["usage"]["total_tokens"], 250);
    assert_eq!(v["actions"].as_array().unwrap().len(), 2);
    assert_eq!(v["proposals"].as_array().unwrap().len(), 1);
    assert_eq!(v["proposals"][0]["tool"], "scale_service");

    // Human (non-JSON) mode streams tokens directly to stdout without duplication.
    let human = {
        let mut c = kctl();
        inv_env(&mut c, &server, &tmp);
        c.args(["gcp", "agent", "-p", "app-pro", "summarize"])
            .assert()
            .success()
    };
    let stdout = String::from_utf8_lossy(&human.get_output().stdout);
    assert_eq!(stdout.trim(), "No firing alerts. Staged min=4 dry-run.");
}
