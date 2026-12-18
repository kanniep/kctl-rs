//! ScopeResolver tests: recursive CRM v3 org/folder walk, 403 resilience,
//! ACTIVE-only filtering, dedup, env-mode pruning, explicit project enrichment.

use std::sync::Arc;

use kctl_core::config::default_mode_map;
use kctl_core::scope::{NodeKind, ScopeSpec};
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn client() -> GcpClient {
    GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
        .await
        .unwrap()
}

fn project(pid: &str, parent: &str, state: &str) -> Value {
    json!({
        "projectId": pid,
        "name": format!("projects/{}", pid.len() + 1000),
        "displayName": pid,
        "parent": parent,
        "state": state,
        "labels": {"env": "test"}
    })
}

async fn mount_org_fixture(server: &MockServer) {
    let folders = |parent: &str, body: Value| {
        let parent = parent.to_string();
        async move {
            Mock::given(method("GET"))
                .and(path("/v3/folders"))
                .and(query_param("parent", parent))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(server)
                .await;
        }
    };
    let projects = |parent: &str, body: Value| {
        let parent = parent.to_string();
        async move {
            Mock::given(method("GET"))
                .and(path("/v3/projects"))
                .and(query_param("parent", parent))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(server)
                .await;
        }
    };

    folders(
        "organizations/1",
        json!({"folders": [
            {"name": "folders/100", "displayName": "Production", "state": "ACTIVE"},
            {"name": "folders/200", "displayName": "Denied", "state": "ACTIVE"},
            {"name": "folders/300", "displayName": "Deleted", "state": "DELETED"}
        ]}),
    )
    .await;
    projects(
        "organizations/1",
        json!({"projects": [project("root-pro", "organizations/1", "ACTIVE")]}),
    )
    .await;

    folders(
        "folders/100",
        json!({"folders": [{"name": "folders/101", "displayName": "Payments", "state": "ACTIVE"}]}),
    )
    .await;
    projects(
        "folders/100",
        json!({"projects": [
            project("pay-pro", "folders/100", "ACTIVE"),
            project("deleted-pro", "folders/100", "DELETE_REQUESTED")
        ]}),
    )
    .await;

    folders("folders/101", json!({"folders": []})).await;
    projects(
        "folders/101",
        json!({"projects": [
            project("batch-pro", "folders/101", "ACTIVE"),
            project("pay-pro", "folders/101", "ACTIVE"),
            project("dev-alpha", "folders/101", "ACTIVE")
        ]}),
    )
    .await;

    // Denied subfolder: both list calls 403 — must not abort sibling discovery.
    for p in ["/v3/folders", "/v3/projects"] {
        Mock::given(method("GET"))
            .and(path(p))
            .and(query_param("parent", "folders/200"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"message": "Permission denied", "status": "PERMISSION_DENIED"}
            })))
            .mount(server)
            .await;
    }
}

#[tokio::test]
async fn org_walk_recurses_dedups_and_warns() {
    let server = MockServer::start().await;
    mount_org_fixture(&server).await;
    let c = client().await;
    let resolver = ScopeResolver::new(&c).with_crm_base(server.uri());
    let spec = ScopeSpec::new(Some("1"), &[], &[], None, None, true)
        .await
        .unwrap();
    let tree = resolver.resolve(&spec, &default_mode_map()).await.unwrap();

    let ids: Vec<&str> = tree
        .projects
        .iter()
        .map(|p| p.project_id.as_str())
        .collect();
    assert_eq!(ids, vec!["batch-pro", "dev-alpha", "pay-pro", "root-pro"]);
    assert_eq!(tree.warnings.len(), 2, "{:?}", tree.warnings);
    assert_eq!(tree.cai_roots.len(), 1);
    assert_eq!(tree.cai_roots[0].as_path(), "organizations/1");

    // Tree shape: org -> [Production -> Payments, Denied(empty), root-pro leaf]; Deleted folder skipped.
    assert_eq!(tree.roots.len(), 1);
    let org = &tree.roots[0];
    assert_eq!(org.kind, NodeKind::Org);
    assert_eq!(org.children.len(), 3);
    assert_eq!(org.children[2].kind, NodeKind::Project);
    assert_eq!(org.children[2].id, "root-pro");
    let prod = &org.children[0];
    assert_eq!(prod.display_name, "Production");
    assert_eq!(prod.children.len(), 2); // Payments folder + pay-pro leaf
    let payments = prod
        .children
        .iter()
        .find(|n| n.kind == NodeKind::Folder)
        .unwrap();
    assert_eq!(payments.display_name, "Payments");
    assert_eq!(payments.children.len(), 2); // batch-pro + dev-alpha (pay-pro deduped)

    // Ancestry is human-readable, root-first.
    let batch = tree
        .projects
        .iter()
        .find(|p| p.project_id == "batch-pro")
        .unwrap();
    assert_eq!(batch.ancestry_path, vec!["org/1", "Production", "Payments"]);
    assert_eq!(batch.ancestry_ids, vec!["1", "100", "101"]);
    assert_eq!(batch.inferred_mode.as_deref(), Some("pro"));
    assert_eq!(batch.labels.get("env").map(String::as_str), Some("test"));
}

#[tokio::test]
async fn env_mode_filters_and_prunes_tree() {
    let server = MockServer::start().await;
    mount_org_fixture(&server).await;
    let c = client().await;
    let resolver = ScopeResolver::new(&c).with_crm_base(server.uri());
    let spec = ScopeSpec::new(Some("1"), &[], &[], None, Some("pro"), true)
        .await
        .unwrap();
    let tree = resolver.resolve(&spec, &default_mode_map()).await.unwrap();
    let ids: Vec<&str> = tree
        .projects
        .iter()
        .map(|p| p.project_id.as_str())
        .collect();
    assert_eq!(ids, vec!["batch-pro", "pay-pro", "root-pro"]);
    // dev-alpha pruned from the Payments leaf set.
    let payments = tree.roots[0].children[0]
        .children
        .iter()
        .find(|n| n.kind == NodeKind::Folder)
        .unwrap();
    assert_eq!(payments.children.len(), 1);
    assert_eq!(payments.children[0].id, "batch-pro");
}

#[tokio::test]
async fn non_recursive_folder_scope() {
    let server = MockServer::start().await;
    mount_org_fixture(&server).await;
    Mock::given(method("GET"))
        .and(path("/v3/folders/100"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"name": "folders/100", "displayName": "Production"})),
        )
        .mount(&server)
        .await;
    let c = client().await;
    let resolver = ScopeResolver::new(&c).with_crm_base(server.uri());
    let spec = ScopeSpec::new(None, &["folders/100".into()], &[], None, None, false)
        .await
        .unwrap();
    let tree = resolver.resolve(&spec, &default_mode_map()).await.unwrap();
    let ids: Vec<&str> = tree
        .projects
        .iter()
        .map(|p| p.project_id.as_str())
        .collect();
    assert_eq!(ids, vec!["pay-pro"]);
    assert_eq!(tree.roots[0].display_name, "Production");
    assert!(
        tree.roots[0]
            .children
            .iter()
            .all(|n| n.kind == NodeKind::Project)
    );
    assert_eq!(tree.cai_roots[0].as_path(), "folders/100");
}

#[tokio::test]
async fn explicit_projects_enriched_and_missing_warns() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v3/projects/app-pro"))
        .respond_with(ResponseTemplate::new(200).set_body_json(project(
            "app-pro",
            "folders/100",
            "ACTIVE",
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects/ghost-pro"))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(json!({"error": {"message": "not found"}})),
        )
        .mount(&server)
        .await;
    let c = client().await;
    let resolver = ScopeResolver::new(&c).with_crm_base(server.uri());
    let spec = ScopeSpec::new(None, &[], &["app-pro,ghost-pro".into()], None, None, true)
        .await
        .unwrap();
    let tree = resolver.resolve(&spec, &default_mode_map()).await.unwrap();
    assert_eq!(tree.projects.len(), 2);
    assert_eq!(tree.warnings.len(), 1);
    let app = tree
        .projects
        .iter()
        .find(|p| p.project_id == "app-pro")
        .unwrap();
    assert_eq!(app.parent.as_ref().unwrap().id, "100");
    assert_eq!(tree.cai_roots.len(), 2);
}

#[tokio::test]
async fn accessible_search_reconstructs_forest_and_prunes_env_mode() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v3/folders:search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "folders": [
                {"name": "folders/100", "displayName": "Production", "parent": "organizations/1", "state": "ACTIVE"},
                {"name": "folders/101", "displayName": "Payments", "parent": "folders/100", "state": "ACTIVE"},
                {"name": "folders/999", "displayName": "Deleted", "parent": "organizations/1", "state": "DELETE_REQUESTED"}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects:search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [
                project("pay-pro", "folders/101", "ACTIVE"),
                project("dev-alpha", "folders/100", "ACTIVE"),
                project("standalone-pro", "folders/777", "ACTIVE"),
                project("gone-pro", "folders/100", "DELETE_REQUESTED")
            ]
        })))
        .mount(&server)
        .await;

    let c = client().await;
    let resolver = ScopeResolver::new(&c).with_crm_base(server.uri());
    let tree = resolver
        .resolve(&ScopeSpec::accessible(), &default_mode_map())
        .await
        .unwrap();

    let ids: Vec<&str> = tree
        .projects
        .iter()
        .map(|p| p.project_id.as_str())
        .collect();
    assert_eq!(ids, vec!["dev-alpha", "pay-pro", "standalone-pro"]);
    assert!(tree.warnings.is_empty(), "{:?}", tree.warnings);
    // Project-scoped CAI roots so project-only SAs work without folder/org CAI IAM.
    assert_eq!(
        tree.cai_roots
            .iter()
            .map(|r| r.as_path())
            .collect::<Vec<_>>(),
        vec![
            "projects/dev-alpha",
            "projects/pay-pro",
            "projects/standalone-pro"
        ]
    );
    // Forest: Production -> [Payments -> pay-pro, dev-alpha], plus orphan standalone-pro at root.
    assert_eq!(tree.roots.len(), 2);
    assert_eq!(tree.roots[0].kind, NodeKind::Folder);
    assert_eq!(tree.roots[0].display_name, "Production");
    assert_eq!(tree.roots[1].kind, NodeKind::Project);
    assert_eq!(tree.roots[1].id, "standalone-pro");
    let pay = tree
        .projects
        .iter()
        .find(|p| p.project_id == "pay-pro")
        .unwrap();
    assert_eq!(pay.ancestry_ids, vec!["100", "101"]);
    assert_eq!(pay.ancestry_path, vec!["Production", "Payments"]);

    // env_mode filtering works on accessible scopes too.
    let mut pro_spec = ScopeSpec::accessible();
    pro_spec.env_mode = Some("pro".into());
    let pro_tree = resolver
        .resolve(&pro_spec, &default_mode_map())
        .await
        .unwrap();
    let pro_ids: Vec<&str> = pro_tree
        .projects
        .iter()
        .map(|p| p.project_id.as_str())
        .collect();
    assert_eq!(pro_ids, vec!["pay-pro", "standalone-pro"]);
}

#[tokio::test]
async fn accessible_search_survives_folders_403() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v3/folders:search"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"message": "Permission denied", "status": "PERMISSION_DENIED"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v3/projects:search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [project("sa-proj-1", "folders/555", "ACTIVE")]
        })))
        .mount(&server)
        .await;

    let c = client().await;
    let resolver = ScopeResolver::new(&c).with_crm_base(server.uri());
    let tree = resolver
        .resolve(&ScopeSpec::accessible(), &default_mode_map())
        .await
        .unwrap();

    assert_eq!(tree.projects.len(), 1);
    assert_eq!(tree.projects[0].project_id, "sa-proj-1");
    assert_eq!(tree.roots.len(), 1);
    assert_eq!(tree.roots[0].kind, NodeKind::Project);
    assert_eq!(tree.warnings.len(), 1);
}
