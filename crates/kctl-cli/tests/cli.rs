//! End-to-end CLI tests (assert_cmd + wiremock): dispatch rules, config, scope tree.

use assert_cmd::Command;
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param};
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
        .stdout(predicates::str::contains("kctl 0.1.0"));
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
